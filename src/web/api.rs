//! HTTP + SSE handlers for the web UI API.
//!
//! Every endpoint answers JSON (`{"error": "..."}` on failures). `POST /api/sessions/{id}/messages`
//! is a delivery endpoint returning `{"accepted": "started" | "queued", "session_id": "<id>"}`
//! (200 JSON, never 409 while a run is active); run events are streamed on the session-level
//! `GET /api/sessions/{id}/events` SSE endpoint (`run_start`, `text_delta`, `thinking_delta`,
//! `assistant_message`, `tool_use_start`, `tool_result`, `subagent_event`, `turn_done`, `error`,
//! `user_message`, `done`, `tasks`, each with a monotonic `seq` and run events with `run_id`).
//!
//! Interactive permission approvals (P1-1) add two session-level SSE events without `run_id`:
//! * `permission_request` — `{type, session_id, request_id, tool_name, reason, summary,
//!   expires_at_ms, seq}` published when an `Ask` decision waits for the user;
//! * `permission_resolved` — `{type, session_id, request_id, tool_name, decision, seq}` where
//!   `decision` is `allow` / `allow_session` / `deny` / `timeout` / `cancelled`.
//! Resolve a pending request with `POST /api/sessions/{id}/permission` (`{"request_id",
//! "decision": "allow"|"allow_session"|"deny"}`; 200 / 400 / 404 unknown / 409 expired).
//! `allow_session` remembers the tool + normalized subject (`PermissionRequest::session_key`)
//! so the same call is auto-allowed for the rest of the session. Still-pending requests are
//! recoverable after page refresh via `GET /api/sessions/{id}` (`pending_approvals`) or
//! `GET /api/sessions/{id}/approvals`.
//!
//! Background-task, session-event and subagent-transcript endpoints:
//!
//! * `GET /api/sessions/{id}/events` — session-level SSE across runs (`?since=<seq>` replays
//!   buffered events before streaming live; lagging receivers are closed for reconnect).
//! * `GET /api/sessions/{id}/tasks` — the session slot's persistent background-task
//!   registry (`slot.tasks`), in registration order. Works while a run is in progress
//!   (even though the slot's context is taken by the running loop) and across turns.
//! * `POST /api/sessions/{id}/tasks/{task_id}/stop` — stop one background task.
//! * `GET /api/agents/{agent_id}/transcript` — a persisted subagent transcript
//!   (`<agent_id>.jsonl`, one raw Anthropic `MessageParam` JSON object per line) plus its
//!   metadata (`<agent_id>.json`, or `null` when missing/corrupt). A malformed JSONL line
//!   yields `500 {"error": "invalid transcript line N: ..."}` rather than being skipped.

use super::runner::{
    apply_effort_override, apply_model_override, build_context, clear_pending_rich,
    configure_ctx, push_pending_rich, slash_command_guard, spawn_supervisor,
    sync_ctx_with_runtime_config, user_run_spec,
};
use super::{InterruptMessage, QueuedMeta, WebState};
use crate::agents::AgentRegistry;
use crate::core::{AgentContext, AgentEvent};
use crate::permissions::{ApprovalDecision, ApprovalResolveError};
use crate::providers::ModelCatalogEntry;
use crate::session;
use crate::session_meta::{self, AttachmentInput};
use crate::skills::{SkillRegistry, expand_slash_command_guarded};
use crate::tasks::TaskState;
use anthropic::types::messages::{ContentBlockParam, MessageContentParam, MessageParam};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::convert::Infallible;
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

/// Default title for sessions without any user text yet.
pub const DEFAULT_TITLE: &str = "新对话";
/// Maximum number of characters in a session title.
const MAX_TITLE_CHARS: usize = 80;
/// Maximum number of characters accepted in a `POST /messages` `content` string (kept below
/// axum's 2 MiB default body limit so oversized payloads get a readable Chinese 413 instead of
/// the extractor's English rejection).
const MAX_MESSAGE_CONTENT_CHARS: usize = 2_000_000;

fn message_too_long_error() -> Response {
    json_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("消息内容过长（上限 {MAX_MESSAGE_CONTENT_CHARS} 字符）"),
    )
}

/// Routes for the `/api` surface (state is attached by [`super::router`]).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/meta", get(meta))
        .route("/api/model-limits", get(model_limits))
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route("/api/sessions/{id}", get(get_session).delete(delete_session))
        .route("/api/sessions/{id}/messages", post(post_message))
        .route("/api/sessions/{id}/abort", post(abort_session))
        .route("/api/sessions/{id}/permission", post(resolve_permission))
        .route("/api/sessions/{id}/approvals", get(get_pending_approvals))
        .route("/api/sessions/{id}/topology", get(get_session_topology))
        .route("/api/sessions/{id}/auto-record", post(auto_record_session))
        .route("/api/sessions/{id}/events", get(session_events))
        .route("/api/sessions/{id}/tasks", get(session_tasks))
        .route("/api/sessions/{id}/tasks/{task_id}/stop", post(stop_task))
        .route("/api/agents/{agent_id}/transcript", get(agent_transcript))
        .merge(super::browser_api::router())
        .merge(super::traffic_api::router())
        .merge(super::vuln_api::router())
        .merge(super::js_rules_api::router())
        .route("/api/{*rest}", any(api_not_found))
}

/// JSON 404 for unknown `/api/*` paths.
pub async fn api_not_found() -> Response {
    json_error(StatusCode::NOT_FOUND, "not found")
}

pub(crate) fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    unix_secs(SystemTime::now())
}

fn validate_id(id: &str) -> Result<(), Response> {
    session::validate_session_id(id)
        .map_err(|err| json_error(StatusCode::BAD_REQUEST, err.to_string()))
}

/// Validate an optional ownership filter (`project_id` / `session_id`) shared by list and
/// filter endpoints: the project must exist (400), the session id must be well formed (400),
/// and when both are given the session must belong to that project (403).
pub(crate) fn validate_scope_filter(
    state: &WebState,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), Response> {
    let project_id = project_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let session_id = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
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
    Ok((project_id, session_id))
}

/// Validate an optional `project_id` scope on a session-scoped endpoint: when present it must
/// name an existing project (400) and the session must belong to it (403). Absent keeps the
/// legacy unscoped behavior.
pub(crate) fn validate_session_project_scope(
    state: &WebState,
    session_id: &str,
    project_id: Option<&str>,
) -> Result<(), Response> {
    let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if state.projects.get(pid).is_none() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("unknown project_id `{pid}`"),
        ));
    }
    let meta = crate::session_meta::load(&state.session_dir, session_id);
    let owner = state.session_project_id(meta.as_ref());
    if owner.as_deref() != Some(pid) {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            format!("session_id `{session_id}` does not belong to project `{pid}`"),
        ));
    }
    Ok(())
}

/// Extract the optional trimmed non-empty `project_id` query parameter.
pub(crate) fn query_project_id(query: &HashMap<String, String>) -> Option<String> {
    query
        .get("project_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Per-session async lock serializing destructive deletion with slot creation/claiming
/// (`POST /messages`, `POST /continue`). Keyed by `(session_dir, session_id)` so separate
/// test/client directories never contend. Weak entries are pruned on each lookup.
pub(crate) fn session_operation_lock(session_dir: &FsPath, id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<(PathBuf, String), Weak<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let map = LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let key = (session_dir.to_path_buf(), id.to_string());
    let mut guard = map
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    guard.insert(key, Arc::downgrade(&lock));
    lock
}

/// Whether `id` currently has a deleted tombstone slot in the session map (session deletion
/// is in progress or failed mid-way). Reads never create a slot.
pub(crate) fn session_slot_deleted(state: &WebState, id: &str) -> bool {
    state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(id)
        .is_some_and(|slot| slot.is_deleted())
}

// ---------------------------------------------------------------------------
// GET /api/meta
// ---------------------------------------------------------------------------

/// Names of the built-in agents, cached once for `GET /api/meta`'s `builtin` flag.
fn builtin_agent_names() -> &'static HashSet<String> {
    static NAMES: OnceLock<HashSet<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        crate::agents::registry::builtin_agents()
            .into_iter()
            .map(|agent| agent.name)
            .collect()
    })
}

async fn meta(State(state): State<Arc<WebState>>) -> Response {
    let tools: Vec<Value> = state
        .tools
        .tools()
        .iter()
        .map(|tool| json!({"name": tool.name(), "description": tool.description()}))
        .collect();
    let skills_registry = SkillRegistry::new(&state.cwd);
    let skills: Vec<Value> = skills_registry
        .list()
        .iter()
        .map(|skill| json!({"name": skill.name, "description": skill.description}))
        .collect();
    let agents_registry = AgentRegistry::new(&state.cwd);
    let builtin_names = builtin_agent_names();
    let agents: Vec<Value> = agents_registry
        .list()
        .iter()
        .map(|agent| {
            json!({
                "name": agent.name,
                "description": agent.description,
                "builtin": builtin_names.contains(agent.name.as_str()),
            })
        })
        .collect();
    let models = state.model_catalog();
    let cfg = state.config_snapshot();
    let reasoning_effort = cfg
        .reasoning_effort
        .clone()
        .unwrap_or_else(|| crate::config::DEFAULT_REASONING_EFFORT.to_string());
    Json(json!({
        "name": "0xSY Agent",
        "version": env!("CARGO_PKG_VERSION"),
        "cwd": state.cwd.display().to_string(),
        "model": cfg.model.as_str(),
        "reasoning_effort": reasoning_effort,
        "models": models,
        "permission_mode": cfg.permission_mode.as_str(),
        "risk_gate": cfg.risk_gate,
        "coordinator_mode": cfg.coordinator_mode,
        "engagement_mode": cfg.engagement_mode.as_str(),
        "engagement_modes": crate::engagement::ENGAGEMENT_MODES,
        "tools": tools,
        "skills": skills,
        "agents": agents,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /api/model-limits
// ---------------------------------------------------------------------------

/// Resolve effective limits for `id` with explicit catalog and ZCode lookup inputs.
///
/// Precedence: settings `model_limits` override > startup catalog entry (gateway catalog
/// already enriched with ZCode defaults) > ZCode built-in table > none.
fn resolve_model_limits_with<F>(
    id: &str,
    cfg: &crate::config::Config,
    catalog: &[ModelCatalogEntry],
    zcode_lookup: F,
) -> (Option<usize>, Option<usize>, &'static str)
where
    F: FnOnce(&str) -> Option<crate::providers::ModelRuleLimits>,
{
    if let Some(limits) = cfg.model_limits.get(id) {
        return (Some(limits.context_window), limits.max_output_tokens, "settings");
    }
    if let Some(entry) = catalog.iter().find(|entry| entry.id == id)
        && let Some(context_window) = entry.context_window
    {
        return (Some(context_window), entry.max_output_tokens, "catalog");
    }
    if let Some(limits) = zcode_lookup(id) {
        return (limits.context_window, limits.max_output_tokens, "zcode");
    }
    (None, None, "fallback")
}

/// Autocompact threshold for the resolved limits of `id`: model-relative when a context window
/// is known, otherwise the flat configured `auto_compact_threshold_tokens`.
fn model_auto_compact_threshold(
    id: &str,
    cfg: &crate::config::Config,
    context_window: Option<usize>,
    max_output_tokens: Option<usize>,
) -> usize {
    match context_window {
        Some(window) => {
            let limits = HashMap::from([(
                id.to_string(),
                crate::config::ModelLimits { context_window: window, max_output_tokens },
            )]);
            crate::context::resolved_auto_compact_threshold(
                id,
                &crate::context::CompactSettings::from_config(cfg),
                &limits,
            )
        }
        None => cfg.auto_compact_threshold_tokens,
    }
}

async fn model_limits(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let id = query.get("model").map(|value| value.trim()).unwrap_or("");
    if id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "model is required" })),
        )
            .into_response();
    }
    let cfg = state.config_snapshot();
    let (context_window, max_output_tokens, source) = resolve_model_limits_with(
        id,
        &cfg,
        &state.models,
        crate::providers::lookup_zcode_model_limits,
    );
    let auto_compact_threshold =
        model_auto_compact_threshold(id, &cfg, context_window, max_output_tokens);
    Json(json!({
        "ok": true,
        "model": id,
        "context_window": context_window,
        "max_output_tokens": max_output_tokens,
        "auto_compact_threshold": auto_compact_threshold,
        "source": source,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Sessions: listing, creation, inspection, deletion
// ---------------------------------------------------------------------------

/// Parse a transcript file into raw Anthropic message JSON objects.
///
/// Returns `Ok(None)` when the file does not exist; `Err` on I/O or parse failures.
pub(crate) fn load_transcript_values(path: &FsPath) -> Result<Option<Vec<Value>>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot read transcript {}: {err}", path.display())),
    };
    let mut messages = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|err| format!("invalid transcript line {}: {err}", index + 1))?;
        messages.push(value);
    }
    Ok(Some(messages))
}

/// Lenient transcript loader for session list/detail: malformed lines are skipped and
/// reported through the returned `corrupt` flag instead of failing the whole session.
/// I/O errors other than `NotFound` still surface as `Err`.
pub(crate) fn load_transcript_values_lenient(
    path: &FsPath,
) -> Result<Option<(Vec<Value>, bool)>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot read transcript {}: {err}", path.display())),
    };
    let mut messages = Vec::new();
    let mut corrupt = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) if value.is_object() => messages.push(value),
            _ => corrupt = true,
        }
    }
    Ok(Some((messages, corrupt)))
}

/// Tags wrapping synthetic user-role messages that must never be treated as real user text
/// for titles, search snippets or auto-title scheduling.
const SYNTHETIC_TAGS: [&str; 3] = ["system-reminder", "task-notification", "subagent-message"];

fn strip_tagged_blocks(text: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(&open) {
        out.push_str(&rest[..start]);
        let after = &rest[start + open.len()..];
        match after.find(&close) {
            Some(end) => rest = &after[end + close.len()..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Strip synthetic `<system-reminder>`, `<task-notification>` and `<subagent-message>`
/// blocks from user-role text. Returns `None` when nothing user-visible remains or the
/// remaining text is the synthetic [`session_meta::CONTINUE_PROMPT`].
pub(crate) fn user_visible_text(text: &str) -> Option<String> {
    let mut cleaned = text.to_string();
    for tag in SYNTHETIC_TAGS {
        cleaned = strip_tagged_blocks(&cleaned, tag);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == session_meta::CONTINUE_PROMPT {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn plain_user_text(message: &MessageParam) -> Option<String> {
    if message.kind() != "user" {
        return None;
    }
    let content = message.content()?;
    match &*content {
        MessageContentParam::Text(text) => Some(text.clone()),
        MessageContentParam::Blocks(blocks) => {
            let mut parts = Vec::new();
            for block in blocks {
                if let ContentBlockParam::Text(text) = block
                    && !text.text.trim().is_empty()
                {
                    parts.push(text.text.as_str());
                }
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join("\n"))
            }
        }
        _ => None,
    }
}

/// Copy of `messages` with synthetic user-role messages removed and reminder/notification
/// blocks stripped from mixed user text; used for title counts/excerpts.
pub(crate) fn visible_messages_for_text(messages: &[MessageParam]) -> Vec<MessageParam> {
    let mut out = Vec::with_capacity(messages.len());
    for message in messages {
        match message.kind() {
            "user" => {
                let Some(raw) = plain_user_text(message) else {
                    continue;
                };
                if let Some(visible) = user_visible_text(&raw) {
                    out.push(MessageParam::user(visible));
                }
            }
            "assistant" => out.push(message.clone()),
            _ => {}
        }
    }
    out
}

/// Extract a short single-line title from the first user message that carries real visible
/// text. Tool-result-only messages, `<system-reminder>` blocks, task notifications, subagent
/// messages and the synthetic continue prompt are skipped. Falls back to [`DEFAULT_TITLE`].
pub(crate) fn extract_title(messages: &[Value]) -> String {
    for message in messages {
        if message.get("role").and_then(Value::as_str) != Some("user") {
            continue;
        }
        let Some(content) = message.get("content") else {
            continue;
        };
        let candidates: Vec<&str> = match content {
            Value::String(text) => vec![text.as_str()],
            Value::Array(blocks) => blocks
                .iter()
                .filter_map(|block| {
                    if block.get("type").and_then(Value::as_str) == Some("text") {
                        block.get("text").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        for raw in candidates {
            let Some(visible) = user_visible_text(raw) else {
                continue;
            };
            let title = normalize_title(&visible);
            if !title.is_empty() {
                return title;
            }
        }
    }
    DEFAULT_TITLE.to_string()
}

/// Collapse whitespace to a single line, trim it and cap it at [`MAX_TITLE_CHARS`].
fn normalize_title(text: &str) -> String {
    let single_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    single_line.chars().take(MAX_TITLE_CHARS).collect()
}

/// Modify time of `path` as unix seconds (0 when unavailable).
fn file_mtime_secs(path: &FsPath) -> u64 {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .map(unix_secs)
        .unwrap_or(0)
}

/// Summary row returned by `GET /api/sessions` (and `POST /api/projects/{id}/sessions`).
#[allow(clippy::too_many_arguments)]
fn session_summary(
    id: &str,
    title: String,
    updated_at: u64,
    message_count: usize,
    custom_title: bool,
    project_id: Option<&str>,
    project_name: Option<&str>,
    corrupt: bool,
    engagement_mode: &str,
    commander: bool,
    running: bool,
    interrupted: bool,
) -> Value {
    let status = if running {
        "running"
    } else if interrupted {
        "interrupted"
    } else {
        "idle"
    };
    json!({
        "id": id,
        "title": title,
        "updated_at": updated_at,
        "message_count": message_count,
        "custom_title": custom_title,
        "project_id": project_id,
        "project_name": project_name,
        "engagement_mode": engagement_mode,
        "commander": commander,
        "corrupt": corrupt,
        "running": running,
        "interrupted": interrupted,
        "status": status,
    })
}

/// Parse an optional boolean query parameter (`true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off`),
/// matching [`super::traffic_api`], [`super::tasks_api`] and `/api/vulns`.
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

async fn list_sessions(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let unassigned = match parse_query_bool(&query, "unassigned") {
        Ok(value) => value,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    // `unassigned=true` selects only sessions with no project and takes precedence over
    // `project_id` (matching the traffic / vulns / tasks / usage APIs). A supplied
    // `project_id` is still validated (unknown -> 400) so typos never look like empty results.
    let raw_project_id = query
        .get("project_id")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let raw_session_id = query
        .get("session_id")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let (project_filter, session_filter) = match validate_scope_filter(
        &state,
        raw_project_id.as_deref(),
        raw_session_id.as_deref(),
    ) {
        Ok((project, session)) => {
            let project = if unassigned { None } else { project };
            (project, session)
        }
        Err(response) => return response,
    };
    // Listing reads every session transcript/meta file; keep that blocking filesystem work
    // off the async executor workers.
    match tokio::task::spawn_blocking(move || {
        list_sessions_blocking(&state, project_filter, session_filter, unassigned)
    })
    .await
    {
        Ok(response) => response,
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("list sessions task failed: {err}"),
        ),
    }
}

fn list_sessions_blocking(
    state: &Arc<WebState>,
    project_filter: Option<String>,
    session_filter: Option<String>,
    unassigned: bool,
) -> Response {
    let read_dir = match std::fs::read_dir(&state.session_dir) {
        Ok(read_dir) => read_dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Json(json!({ "sessions": [] })).into_response();
        }
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("cannot read session directory: {err}"),
            );
        }
    };

    let mut ids: BTreeSet<String> = BTreeSet::new();
    for entry in read_dir {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                tracing::debug!(%err, "skipping unreadable session directory entry");
                continue;
            }
        };
        let path = entry.path();
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
        if session::is_precompact_archive_file_name(name) {
            continue;
        }
        let id = name
            .strip_suffix(".meta.json")
            .or_else(|| name.strip_suffix(".jsonl"));
        let Some(id) = id else { continue };
        if session::validate_session_id(id).is_ok() {
            ids.insert(id.to_string());
        }
    }

    let running_ids: std::collections::HashSet<String> = state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|(_, slot)| slot.running.load(std::sync::atomic::Ordering::SeqCst))
        .map(|(id, _)| id.clone())
        .collect();
    let mut sessions: Vec<(
        String,
        String,
        u64,
        usize,
        bool,
        Option<String>,
        bool,
        String,
        bool,
        bool,
        bool,
    )> = Vec::new();
    for id in &ids {
        if let Some(filter) = session_filter.as_deref()
            && id != filter
        {
            continue;
        }
        let transcript_path = match session::transcript_path(&state.session_dir, id) {
            Ok(path) => path,
            Err(_) => continue,
        };
        let has_transcript = transcript_path.is_file();
        let meta = session_meta::load(&state.session_dir, id);
        if !has_transcript && meta.is_none() {
            continue;
        }
        let mut corrupt = false;
        let messages = if has_transcript {
            match load_transcript_values_lenient(&transcript_path) {
                Ok(Some((messages, transcript_corrupt))) => {
                    corrupt = transcript_corrupt;
                    messages
                }
                Ok(None) => {
                    if meta.is_none() {
                        continue;
                    }
                    Vec::new()
                }
                Err(err) => {
                    tracing::debug!(path = %transcript_path.display(), %err, "skipping unreadable session file");
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let mtime = if has_transcript { file_mtime_secs(&transcript_path) } else { 0 };
        let effective_project_id = state.session_project_id(meta.as_ref());
        if unassigned {
            if effective_project_id.is_some() {
                continue;
            }
        } else if let Some(filter) = project_filter.as_deref() {
            if effective_project_id.as_deref() != Some(filter) {
                continue;
            }
        }
        let derived_title = || {
            if messages.is_empty() {
                DEFAULT_TITLE.to_string()
            } else {
                extract_title(&messages)
            }
        };
        let (title, updated_at, custom_title) = match &meta {
            Some(meta) => {
                let title = if meta.title.trim().is_empty() {
                    derived_title()
                } else {
                    meta.title.clone()
                };
                let updated_at = if meta.updated_at_ms > 0 {
                    (meta.updated_at_ms / 1000).max(mtime)
                } else {
                    mtime
                };
                (title, updated_at, meta.custom_title)
            }
            None => (derived_title(), mtime, false),
        };
        let engagement_mode = meta
            .as_ref()
            .map(|m| m.engagement_mode.as_str())
            .unwrap_or("red_team")
            .to_string();
        let commander = meta.as_ref().is_some_and(|m| m.commander);
        let running = running_ids.contains(id);
        let interrupted = !running && session_meta::is_interrupted_values(&messages);
        sessions.push((
            id.clone(),
            title,
            updated_at,
            messages.len(),
            custom_title,
            effective_project_id,
            corrupt,
            engagement_mode,
            commander,
            running,
            interrupted,
        ));
    }

    sessions.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let rows: Vec<Value> = sessions
        .iter()
        .map(
            |(
                id,
                title,
                updated_at,
                count,
                custom_title,
                project_id,
                corrupt,
                engagement_mode,
                commander,
                running,
                interrupted,
            )| {
                let project_name = state.project_name(project_id.as_deref());
                session_summary(
                    id,
                    title.clone(),
                    *updated_at,
                    *count,
                    *custom_title,
                    project_id.as_deref(),
                    project_name.as_deref(),
                    *corrupt,
                    engagement_mode,
                    *commander,
                    *running,
                    *interrupted,
                )
            },
        )
        .collect();
    Json(json!({ "sessions": rows })).into_response()
}

#[derive(Debug, Deserialize, Default)]
struct CreateSessionRequest {
    #[serde(default)]
    project_id: Option<String>,
    /// Optional engagement mode override (`red_team` | `src`); defaults to the configured mode.
    #[serde(default)]
    mode: Option<String>,
    /// When true, create a 「指挥」 commander session (conversational master controller).
    #[serde(default)]
    commander: Option<bool>,
}

/// `POST /api/sessions` — compatibility alias for `POST /api/projects/{project_id}/sessions`.
/// A `project_id` is required: creating a session without a project is rejected with 400.
/// `mode` is accepted from the JSON body (`{ "mode": "src" | "red_team" }`) or `?mode=`
/// (body wins), matching the project-scoped endpoint.
async fn create_session(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
    body: axum::body::Bytes,
) -> Response {
    let parsed: CreateSessionRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        CreateSessionRequest::default()
    } else {
        match serde_json::from_slice::<CreateSessionRequest>(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
            }
        }
    };
    let Some(project_id) = parsed
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "project_id is required; create a project first",
        );
    };
    let Some(project) = state.projects.get(project_id) else {
        return json_error(StatusCode::NOT_FOUND, format!("project not found: {project_id}"));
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
        Some(raw) => match raw.parse::<crate::engagement::EngagementMode>() {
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
    let commander = parsed.commander.unwrap_or(false);
    match super::project_api::create_session_for_project(&state, &project, mode, commander) {
        Ok(meta) => Json(json!({
            "ok": true,
            "id": meta.id,
            "title": meta.title,
            "project_id": meta.project_id,
            "cwd": meta.cwd,
            "engagement_mode": meta.engagement_mode.as_str(),
            "commander": meta.commander,
        }))
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn get_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    // A session with a tombstone slot is being deleted (or failed mid-deletion): never serve
    // its detail, even if some files are still on disk.
    if session_slot_deleted(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let path = match session::transcript_path(&state.session_dir, &id) {
        Ok(path) => path,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let meta = session_meta::load(&state.session_dir, &id);
    let project_id = state.session_project_id(meta.as_ref());
    let project_name = state.project_name(project_id.as_deref());
    let cwd = state.effective_session_cwd(meta.as_ref()).to_string_lossy().into_owned();
    let engagement_mode = meta
        .as_ref()
        .map(|m| m.engagement_mode.as_str())
        .unwrap_or("red_team");
    let commander = meta.as_ref().is_some_and(|m| m.commander);
    // Main agent's numbered task plan (persisted separately from the transcript; `null` when
    // the session has no plan).
    let plan = crate::plan::load_plan(&state.session_dir, &id);
    // Main agent's network/attack topology (persisted separately; `null` when none).
    let topology = crate::topology::load_topology(&state.session_dir, &id);
    let slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    let mut ctx_last_tokens: Option<usize> = None;
    let snapshot = state.config_snapshot();
    let effective_limits = state.effective_model_limits_for(&snapshot);
    // BUG-42: when the slot has no live context (server restart / dropped ctx), resolve the
    // compaction threshold against the persisted session model override if any instead of
    // always using the global default model.
    let effective_model = meta
        .as_ref()
        .and_then(|meta| meta.model.as_deref())
        .map(str::trim)
        .filter(|model| !model.is_empty())
        .unwrap_or(snapshot.model.as_str());
    let mut compact_threshold = crate::context::resolved_auto_compact_threshold(
        effective_model,
        &crate::context::CompactSettings::from_config(&snapshot),
        &effective_limits,
    );
    let mut ctx_output_schema: Option<Value> = None;
    let mut ctx_structured_output: Option<Value> = None;
    // Read the existing slot only (never create one from a GET); `running` lets clients
    // initialize the stop button when switching back to an active session.
    let running = slot
        .as_ref()
        .is_some_and(|slot| slot.running.load(Ordering::SeqCst));
    let has_pending = match &slot {
        Some(slot) => {
            let coord = slot.coord.lock().await;
            !coord.interrupts.is_empty()
                || !slot.inbox.lock().await.is_empty()
                || super::runner::has_pending_rich(slot)
                || slot.tasks.has_pending_model_messages()
        }
        None => false,
    };
    if let Some(slot) = &slot {
        let guard = slot.ctx.lock().await;
        if let Some(ctx) = guard.as_ref() {
            ctx_last_tokens = ctx.last_context_tokens;
            compact_threshold = crate::context::resolved_auto_compact_threshold(
                &ctx.model,
                &ctx.compact,
                &ctx.model_limits,
            );
            ctx_output_schema = ctx.output_schema.clone();
            ctx_structured_output = ctx.structured_output.clone();
        }
    }

    match load_transcript_values_lenient(&path) {
        Ok(Some((messages, corrupt))) => {
            let title = match &meta {
                Some(m) if !m.title.trim().is_empty() => m.title.clone(),
                _ => extract_title(&messages),
            };
            let mtime = file_mtime_secs(&path);
            let updated_at = match &meta {
                Some(m) if m.updated_at_ms > 0 => (m.updated_at_ms / 1000).max(mtime),
                _ => mtime,
            };
            let busy = slot.as_ref().is_some_and(|slot| slot.is_busy());
            let typed: Vec<MessageParam> = messages
                .iter()
                .cloned()
                .map(MessageParam::from_raw)
                .collect();
            let context_tokens = ctx_last_tokens
                .or_else(|| meta.as_ref().and_then(|meta| meta.last_context_tokens))
                .or_else(|| {
                    if typed.is_empty() {
                        None
                    } else {
                        Some(crate::context::estimate_tokens(&typed))
                    }
                });
            let interrupted = !busy && !messages.is_empty() && session_meta::is_interrupted_values(&messages);
            let interrupted_reason = if interrupted {
                json!("上次运行未正常结束")
            } else {
                Value::Null
            };
            if corrupt {
                tracing::warn!(session_id = %id, path = %path.display(), "session transcript is corrupt; serving recovered messages");
            }
            let mut body = json!({
                "id": id,
                "title": title,
                "updated_at": updated_at,
                "messages": messages,
                "project_id": project_id.clone(),
                "project_name": project_name.clone(),
                "engagement_mode": engagement_mode,
                "commander": commander,
                "cwd": cwd.clone(),
                "plan": plan.clone(),
                "topology": topology.clone(),
                "context_tokens": context_tokens,
                "compact_threshold": compact_threshold,
                "interrupted": interrupted,
                "interrupted_reason": interrupted_reason,
                "output_schema": ctx_output_schema,
                "structured_output": ctx_structured_output,
                "running": running,
                "has_pending": has_pending,
                "pending_approvals": pending_approvals_json(&state, &id),
                "reviewer_reports": super::reviewer::load_reports(&state.session_dir, &id),
                "corrupt": corrupt,
                "transcript_corrupt": corrupt,
            });
            if corrupt {
                body["warning"] = json!("会话记录部分损坏，已跳过无法解析的行");
            }
            // Re-check after the (blocking) file read: deletion may have started meanwhile.
            if session_slot_deleted(&state, &id) {
                return json_error(StatusCode::NOT_FOUND, "session not found");
            }
            Json(body).into_response()
        }
        Ok(None) => {
            // A session created via `POST /api/projects/{id}/sessions` has only a
            // `.meta.json` (no transcript until the first message): return an empty detail.
            // A valid-looking id with neither transcript nor meta is a genuine 404.
            let Some(meta) = meta.as_ref() else {
                return json_error(StatusCode::NOT_FOUND, "session not found");
            };
            let title = meta
                .title
                .clone();
            let title = if title.trim().is_empty() {
                DEFAULT_TITLE.to_string()
            } else {
                title
            };
            let updated_at = if meta.updated_at_ms > 0 {
                meta.updated_at_ms / 1000
            } else {
                now_unix_secs()
            };
            if session_slot_deleted(&state, &id) {
                return json_error(StatusCode::NOT_FOUND, "session not found");
            }
            Json(json!({
                "id": id,
                "title": title,
                "updated_at": updated_at,
                "messages": [],
                "project_id": project_id,
                "project_name": project_name,
                "engagement_mode": engagement_mode,
                "commander": commander,
                "cwd": cwd,
                "plan": plan,
                "topology": topology,
                "context_tokens": Value::Null,
                "compact_threshold": compact_threshold,
                "interrupted": false,
                "interrupted_reason": Value::Null,
                "output_schema": Value::Null,
                "structured_output": Value::Null,
                "running": running,
                "has_pending": has_pending,
                "pending_approvals": pending_approvals_json(&state, &id),
                "reviewer_reports": super::reviewer::load_reports(&state.session_dir, &id),
                "corrupt": false,
                "transcript_corrupt": false,
            }))
            .into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

/// Lightweight persisted topology for session `id` (BUG-20): `{"topology": <object|null>}`
/// with the same shape as the `topology` field of `GET /api/sessions/{id}`, without loading
/// the transcript. Invalid ids return 400; missing/deleted sessions return 404.
async fn get_session_topology(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    if !session_exists(&state, &id) || session_slot_deleted(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let topology = crate::topology::load_topology(&state.session_dir, &id);
    Json(json!({ "topology": topology })).into_response()
}

/// Backfill automatic topology + JS intelligence for an idle session from already-captured
/// traffic and vulnerability annotations (used by the end-of-run recorder and manual refresh).
async fn auto_record_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    if !session_exists(&state, &id) || session_slot_deleted(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let slot = state.slot(&id);
    if slot.is_busy() {
        return json_error(StatusCode::CONFLICT, "session is running");
    }
    let ctx = match super::runner::build_context(&state, &id, &slot) {
        Ok(ctx) => ctx,
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let force_js = query
        .get("force_js")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"));
    let outcome = super::auto_record::auto_record_session(&state, &slot, &ctx, None, true, force_js).await;
    Json(json!({ "ok": true, "outcome": outcome })).into_response()
}

async fn delete_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    match delete_session_core(&state, &id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(response) => response,
    }
}

/// Removes a slot from the shared session map when the function scope exits (success or
/// error), provided the map still holds this exact slot. Keeps a deleted tombstone visible
/// during file removal and guarantees cleanup on early returns.
struct SessionSlotRemovalGuard<'a> {
    state: &'a Arc<WebState>,
    id: &'a str,
    slot: Arc<super::SessionSlot>,
}

impl Drop for SessionSlotRemovalGuard<'_> {
    fn drop(&mut self) {
        let mut sessions = self
            .state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if sessions
            .get(self.id)
            .is_some_and(|current| Arc::ptr_eq(current, &self.slot))
        {
            sessions.remove(self.id);
        }
    }
}

/// Shared session deletion logic (used by `DELETE /api/sessions/{id}` and project force
/// deletion): removes the runtime slot, stops/kills background tasks, clears pending work,
/// and deletes transcript, memory, meta and uploaded attachments. Returns 409 when the
/// session is currently running.
pub(crate) async fn delete_session_core(
    state: &Arc<WebState>,
    id: &str,
) -> Result<(), Response> {
    if let Err(response) = validate_id(id) {
        return Err(response);
    }
    // Serialize deletion with slot creation/claim (`POST /messages`, `POST /continue`):
    // either the request wins and starts a run (then deletion sees busy -> 409), or deletion
    // wins and the request observes the removed session instead of resurrecting it.
    let op_lock = session_operation_lock(&state.session_dir, id);
    let _op_guard = op_lock.lock().await;

    enum SlotEntry {
        Existing(Arc<super::SessionSlot>),
        Tombstone(Arc<super::SessionSlot>),
    }
    // Atomic lookup-or-tombstone under the sessions map lock: while files are being removed,
    // any concurrent `state.slot()` observes a deleted slot instead of creating a new live one.
    let entry = {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match sessions.get(id) {
            Some(slot) => SlotEntry::Existing(Arc::clone(slot)),
            None => {
                let tombstone = Arc::new(super::SessionSlot::new());
                tombstone.deleted.store(true, Ordering::SeqCst);
                tombstone.cancel.store(true, Ordering::SeqCst);
                tombstone.attach_state(state, id);
                sessions.insert(id.to_string(), Arc::clone(&tombstone));
                SlotEntry::Tombstone(tombstone)
            }
        }
    };
    let slot = match entry {
        SlotEntry::Existing(slot) => {
            // Serialize with idle/busy transitions. Only an active main run/supervisor blocks
            // deletion with 409; background tasks are stopped below instead of leaking
            // events/auto-continue into a deleted session.
            let mut coord = slot.coord.lock().await;
            if slot.is_busy() {
                return Err(json_error(StatusCode::CONFLICT, "session is already running"));
            }
            slot.deleted.store(true, Ordering::SeqCst);
            slot.cancel.store(true, Ordering::SeqCst);
            // Release any pending permission approval waiters (the run is being removed).
            state.approvals.cancel_session(id);
            state.approvals.clear_session(id);
            slot.inbox.lock().await.clear();
            coord.interrupts.clear();
            coord.pending_model = None;
            coord.pending_effort = None;
            slot.queued_meta
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
            *slot
                .pending_output_format
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
            clear_pending_rich(&slot);
            // Stop every active background task: set its cooperative cancel flag, terminate
            // bash process trees, and mark the registry entry killed (dedup notifications).
            for task_id in slot.tasks.active_ids() {
                if let Some(task) = slot.tasks.get(&task_id) {
                    if let Some(flag) = &task.cancel_flag {
                        flag.store(true, Ordering::SeqCst);
                    }
                    if task.kind == crate::tasks::TaskKind::Bash {
                        crate::tools::task_stop::stop_bash_task_process(&task).await;
                    }
                }
                let _ = slot.tasks.kill(&task_id);
            }
            // Drop any pending task/subagent notifications so nothing can auto-continue or
            // emit a late message for the removed session.
            let _ = slot.tasks.drain_notifications();
            let _ = slot.tasks.drain_parent_messages();
            drop(coord);
            // Release any idle context held by the deleted slot; in-flight supervisors
            // observe `deleted` and exit without publishing events or auto-continuing.
            let _ = slot.ctx.lock().await.take();
            slot
        }
        SlotEntry::Tombstone(slot) => slot,
    };
    // From here on the slot is marked deleted and remains in the map (as a tombstone) until
    // this guard drops, so concurrent requests never see a live replacement mid-deletion.
    let _removal_guard = SessionSlotRemovalGuard {
        state,
        id,
        slot: Arc::clone(&slot),
    };
    // Stop the slot-level background-agent event sink (BUG-55) so no late subagent events
    // can be published for the removed session.
    super::runner::shutdown_background_event_sink(id);

    let transcript = match session::transcript_path(&state.session_dir, id) {
        Ok(path) => path,
        Err(err) => return Err(json_error(StatusCode::BAD_REQUEST, err.to_string())),
    };
    let memory = match session::memory_path(&state.session_dir, id) {
        Ok(path) => path,
        Err(err) => return Err(json_error(StatusCode::BAD_REQUEST, err.to_string())),
    };
    let plan_file = crate::plan::plan_path(&state.session_dir, id);
    let blackboard_file = crate::blackboard::blackboard_path(&state.session_dir, id);
    let coverage_file = crate::coverage::coverage_path(&state.session_dir, id);
    let reviewer_file = super::reviewer::reports_path(&state.session_dir, id);
    // Tombstone the session topology under the same per-session lock the topology writers use,
    // then remove the file. In-flight js_analyze / update_topology calls either finish before
    // this point (and are removed now) or observe the tombstone and abort instead of recreating
    // an orphan `<id>.topology.json`.
    {
        let session_dir = state.session_dir.clone();
        let sid = id.to_string();
        let removed = crate::topology::with_session_topology_lock(&session_dir, &sid, || {
            crate::topology::mark_session_deleted(&session_dir, &sid);
            crate::topology::delete_topology(&session_dir, &sid)
        });
        if let Err(err) = removed
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(session_id = %id, %err, "failed to remove session topology");
        }
    }
    {
        let _guard = super::lock_meta_io();
        for path in [
            Some(transcript),
            Some(memory),
            Some(session_meta::meta_path(&state.session_dir, id)),
            plan_file,
            coverage_file,
            Some(reviewer_file),
        ]
        .into_iter()
        .flatten()
        {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    crate::topology::unmark_session_deleted(&state.session_dir, id);
                    return Err(json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("cannot remove {}: {err}", path.display()),
                    ));
                }
            }
        }
    }
    // Remove the blackboard file under the same process-wide lock the blackboard tool uses so
    // an in-flight load→save cannot interleave with deletion (the lock is acquired outside
    // `lock_meta_io` to keep the lock ordering acyclic). Waiting for that global lock runs on
    // the blocking pool so a slow blackboard tool never stalls a Tokio worker.
    if let Some(blackboard_file) = blackboard_file {
        let path = blackboard_file.clone();
        let remove_result = match tokio::task::spawn_blocking(move || {
            crate::blackboard::with_blackboard_lock(|| std::fs::remove_file(&blackboard_file))
        })
        .await
        {
            Ok(result) => result,
            Err(err) => {
                crate::topology::unmark_session_deleted(&state.session_dir, id);
                return Err(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("cannot remove {}: {err}", path.display()),
                ));
            }
        };
        match remove_result {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                crate::topology::unmark_session_deleted(&state.session_dir, id);
                return Err(json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("cannot remove {}: {err}", path.display()),
                ));
            }
        }
    }
    // Drop index.json entries pointing at the removed session so `--continue` never resolves
    // to a deleted transcript.
    if let Err(err) = session::remove_session_from_index(&state.session_dir, id) {
        tracing::warn!(session_id = %id, %err, "failed to remove deleted session from index");
    }
    // Remove pre-compaction transcript archives belonging to this session as well.
    session::remove_precompact_archives(&state.session_dir, id);
    // BUG-53: drop persisted tool results for this session (`tool-results/<id>/`).
    let removed_tool_results = session::remove_session_tool_results(&state.session_dir, id);
    if removed_tool_results > 0 {
        tracing::info!(
            session_id = %id,
            removed = removed_tool_results,
            "removed persisted session tool results"
        );
    }
    // Remove uploaded attachments for this session (best effort, never blocks deletion).
    let attachments_dir = session_meta::attachments_root_dir().join(id);
    match std::fs::remove_dir_all(&attachments_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(
                session_id = %id,
                path = %attachments_dir.display(),
                %err,
                "failed to remove session attachments"
            );
        }
    }
    // Stop browser instances (Chrome/sidecar) started for this session so deletion never
    // leaves logged-in browser processes running in the background.
    let stopped_browsers = state.browser_pool.stop_session(id).await;
    if stopped_browsers > 0 {
        tracing::info!(session_id = %id, stopped = stopped_browsers, "stopped browser instances for deleted session");
    }
    // Session-derived data stored outside the session directory. Each is best effort and
    // never blocks deletion (the session itself is already gone at this point).
    remove_session_derived_data(state, id);
    Ok(())
}

/// Remove data that belongs to `session_id` but lives outside the session directory:
/// * persisted subagent transcripts (`<transcript_dir>/<agent_id>.jsonl|.json|.log`) whose
///   recorded owner is this session — they may contain credentials, exploit code and raw
///   tool output, so they must not outlive the session;
/// * persisted background Bash commands (`<tasks_dir>/<task_id>.json|.log`) started by it;
/// * its token usage ledger entries.
///
/// Unattributed legacy records (written before ownership was tracked) belong to the default
/// project, not to any single session, so deleting a session leaves them in place (purging the
/// default project removes them, see `remove_project_transcripts`);
/// see `docs/design/05-Web控制台与API.md`.
fn remove_session_derived_data(state: &WebState, session_id: &str) {
    let transcript_dir = state.transcript_dir();
    let mut removed_transcripts = 0usize;
    if let Ok(entries) = std::fs::read_dir(&transcript_dir) {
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
            if !is_valid_agent_id(agent_id) {
                continue;
            }
            // Only transcripts that record *this* session. Project-only transcripts (no
            // session) are removed by project deletion, not by any single session.
            let owned = crate::agents::runtime::read_transcript_owner(&transcript_dir, agent_id)
                .is_some_and(|owner| {
                    crate::agents::runtime::transcript_owned_by(&owner, Some(session_id), None, None)
                });
            if owned {
                crate::agents::runtime::remove_transcript_files(&transcript_dir, agent_id);
                removed_transcripts += 1;
            }
        }
    }
    if removed_transcripts > 0 {
        tracing::info!(
            session_id,
            removed = removed_transcripts,
            "removed subagent transcripts for deleted session"
        );
    }
    let removed_tasks =
        crate::tasks::remove_bash_task_files(crate::tasks::BashTaskOwner::Session(session_id));
    if removed_tasks > 0 {
        tracing::info!(
            session_id,
            removed = removed_tasks,
            "removed background command records for deleted session"
        );
    }
    let removed_usage = state.usage.remove_session(session_id);
    if removed_usage > 0 {
        tracing::info!(
            session_id,
            removed = removed_usage,
            "removed usage ledger entries for deleted session"
        );
    }
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/messages (JSON accepted: started | queued)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SendMessageRequest {
    content: String,
    /// Optional model id override for this and subsequent turns of the session.
    #[serde(default)]
    model: Option<String>,
    /// Optional reasoning effort override (`none|low|medium|high|xhigh|max`) for this and
    /// subsequent turns of the session.
    #[serde(default)]
    reasoning_effort: Option<String>,
    /// Delivery mode while a run is active: `queue` (default) or `interrupt`.
    #[serde(default)]
    mode: Option<String>,
    /// Optional client-side id echoed in `run_start` / `user_message` events.
    #[serde(default)]
    client_id: Option<String>,
    /// Optional JSON Schema forcing structured output on subsequent runs of this session.
    #[serde(default)]
    output_schema: Option<Value>,
    /// Clear a previously configured structured output schema for this session.
    #[serde(default)]
    clear_output_schema: Option<bool>,
    /// Optional uploaded attachments referenced by id (resolved server-side).
    #[serde(default)]
    attachments: Option<Vec<AttachmentInput>>,
    /// Compatibility path: project id used only when the target session has no `.meta.json`
    /// yet. Ignored when the session already has metadata with a valid project.
    #[serde(default)]
    project_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageMode {
    Queue,
    Interrupt,
}

/// RAII guard for an idle `POST /messages` run that has taken the slot context out while
/// preparing it. If the request future is cancelled (client disconnect) or errors/panics
/// before the supervisor is spawned, the guard puts the context back and clears the
/// `active`/`running` flags it may have set, so the session can never get stuck busy.
struct PendingIdleRun {
    slot: Arc<super::SessionSlot>,
    ctx: Option<AgentContext>,
    flags_set: bool,
    committed: bool,
}

impl Drop for PendingIdleRun {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let flags_set = self.flags_set;
        let clear_flags = |slot: &super::SessionSlot| {
            if flags_set {
                slot.running.store(false, Ordering::SeqCst);
                slot.active.store(false, Ordering::SeqCst);
            }
        };
        // Restore the context *before* releasing the busy flags: a concurrent POST that
        // observes `active == false` must never take an empty `slot.ctx` and rebuild stale
        // history from disk while this context is still on its way back.
        match self.ctx.take() {
            Some(ctx) => match self.slot.ctx.try_lock() {
                Ok(mut guard) => {
                    if guard.is_none() {
                        *guard = Some(ctx);
                    }
                    clear_flags(&self.slot);
                }
                Err(_) => {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let slot = Arc::clone(&self.slot);
                        handle.spawn(async move {
                            let mut guard = slot.ctx.lock().await;
                            if guard.is_none() {
                                *guard = Some(ctx);
                            }
                            if flags_set {
                                slot.running.store(false, Ordering::SeqCst);
                                slot.active.store(false, Ordering::SeqCst);
                            }
                        });
                    } else {
                        clear_flags(&self.slot);
                    }
                }
            },
            None => clear_flags(&self.slot),
        }
    }
}

/// Enqueue a plain-text message for the active run. Callers must hold `slot.coord` so
/// concurrent producers are serialized; the correlation metadata is pushed before the inbox
/// entry becomes visible so a consumer draining the inbox (without `coord`) always finds the
/// matching `client_id` and can never mis-attribute a later queued message.
async fn enqueue_queued_message(
    slot: &super::SessionSlot,
    content: String,
    client_id: Option<String>,
) {
    slot.queued_meta
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push_back(QueuedMeta {
            content: content.clone(),
            client_id,
        });
    slot.inbox.lock().await.push(content);
}

async fn post_message(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    payload: Result<Json<SendMessageRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    let Json(body) = match payload {
        Ok(json) => json,
        Err(rejection) => {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                return message_too_long_error();
            }
            return json_error(StatusCode::BAD_REQUEST, rejection.body_text());
        }
    };
    if body.content.chars().count() > MAX_MESSAGE_CONTENT_CHARS {
        return message_too_long_error();
    }
    if body.content.trim().is_empty()
        && body.attachments.as_ref().is_none_or(|items| items.is_empty())
    {
        return json_error(StatusCode::BAD_REQUEST, "content must not be empty");
    }
    // Build the rich user `MessageParam` (and validate attachment ids / files) up front so
    // bad attachments fail with 400 before touching the session slot.
    let mut rich_message: Option<MessageParam> = match body.attachments.as_deref() {
        Some(items) if !items.is_empty() => {
            match session_meta::build_user_message_with_attachments(
                &session_meta::attachments_root_dir(),
                &id,
                &body.content,
                items,
            ) {
                Ok(message) => Some(message),
                Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
            }
        }
        _ => None,
    };
    // Validate the optional reasoning effort override before touching the session slot.
    let reasoning_effort = match body.reasoning_effort.as_deref() {
        None => None,
        Some(raw) => match crate::config::normalize_reasoning_effort(raw) {
            Some(level) => Some(level.to_string()),
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "invalid reasoning_effort `{raw}` (expected one of none, low, medium, high, xhigh, max)"
                    ),
                );
            }
        },
    };
    // Validate the optional model override against the fetched catalog (when available).
    let requested_model = body
        .model
        .as_deref()
        .map(str::trim)
        .filter(|model| !model.is_empty())
        .map(str::to_string);
    let runtime_cfg = state.config_snapshot();
    if let Some(model) = &requested_model
        && !state.models.is_empty()
        && !state.models.iter().any(|entry| entry.id == *model)
        && *model != runtime_cfg.model
    {
        return json_error(StatusCode::BAD_REQUEST, format!("unknown model `{model}`"));
    }

    let mode = match body.mode.as_deref() {
        None | Some("queue") => MessageMode::Queue,
        Some("interrupt") => MessageMode::Interrupt,
        Some(other) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid mode `{other}` (expected `queue` or `interrupt`)"),
            );
        }
    };

    if let Some(schema) = &body.output_schema {
        if !schema.is_object() && !schema.is_boolean() {
            return json_error(
                StatusCode::BAD_REQUEST,
                "output_schema must be a JSON object or boolean schema",
            );
        }
    }

    // Serialize with session deletion (and concurrent posts) before touching meta/session
    // state: a delete in progress removes files first, so after waiting we observe the
    // removed session; if we win the lock, deletion waits until our slot/run is committed
    // and then answers 409 instead of deleting a running session.
    let op_lock = session_operation_lock(&state.session_dir, &id);
    let _op_guard = op_lock.lock().await;

    // "Project first, then session": a session must have been created under a project (its
    // `.meta.json` carries `project_id`) before messages are accepted. Compatibility path:
    // a caller may pass `project_id` in the body for a session id that has no meta yet.
    let body_project_id = body
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|project_id| !project_id.is_empty())
        .map(str::to_string);
    let existing_meta = session_meta::load(&state.session_dir, &id);
    if existing_meta.is_none() && body_project_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "project_id is required; create a project first (create a session via POST /api/projects/{project_id}/sessions)",
        );
    }
    if let Some(project_id) = body_project_id.as_deref() {
        if state.projects.get(project_id).is_none() {
            return json_error(StatusCode::BAD_REQUEST, format!("unknown project_id `{project_id}`"));
        }
        // A session that already belongs to a project may not be messaged with another
        // project's id in the body (the body project_id is only a creation fallback).
        if let Some(owner) = existing_meta
            .as_ref()
            .and_then(|meta| meta.project_id.as_deref())
            .map(str::trim)
            .filter(|owner| !owner.is_empty())
            && state.projects.get(owner).is_some()
            && owner != project_id
        {
            return json_error(
                StatusCode::FORBIDDEN,
                format!("session_id `{id}` does not belong to project `{project_id}`"),
            );
        }
    }
    if let Err(err) = ensure_initial_meta_before_first_run(
        &state,
        &id,
        &body.content,
        rich_message.is_some(),
        body_project_id.as_deref(),
    ) {
        tracing::warn!(session_id = %id, %err, "failed to persist initial session meta");
    }

    let slot = state.slot(&id);
    if body.clear_output_schema.unwrap_or(false) {
        *slot
            .pending_output_format
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(crate::web::PendingOutputFormat::Clear);
    } else if let Some(schema) = body.output_schema.clone() {
        *slot
            .pending_output_format
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(crate::web::PendingOutputFormat::Set(schema));
    }
    let content = body.content;
    let client_id = body.client_id;
    // Expand slash commands once, *outside* `slot.coord`, so a slow embedded shell expansion
    // never blocks supervisor transitions or `GET /api/sessions/{id}` (`has_pending`). The
    // per-session operation lock already serializes this request with deletion and other
    // submissions; the active/idle decision is taken (and re-checked) under `coord` below.
    // Expansion must use the session's effective working directory (project cwd), matching
    // the idle run path; the global configured cwd may lack the session's project skills.
    let expanded_plain = if rich_message.is_none() {
        let meta = session_meta::load(&state.session_dir, &id);
        let effective_cwd = state.effective_session_cwd(meta.as_ref());
        let skills = SkillRegistry::new(&effective_cwd);
        let (shell_traffic, shell_policy) = if content.trim_start().starts_with('/') {
            slash_command_guard(&state, &id, &slot)
        } else {
            (None, None)
        };
        expand_slash_command_guarded(
            &skills,
            &effective_cwd,
            &content,
            shell_traffic.as_ref(),
            shell_policy.as_ref(),
        )
        .await
        .unwrap_or_else(|| content.clone())
    } else {
        content.clone()
    };
    // Serialize the idle/busy decision with the per-slot supervisor.
    let mut coord = slot.coord.lock().await;
    if slot.is_deleted() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    if slot.active.load(Ordering::SeqCst) {
        // A run (or the supervisor's transition between runs) owns the session.
        if let Some(message) = rich_message.take() {
            // Rich messages with attachments run as their own next user turn after the
            // current run finishes (never flattened into the string inbox). `mode:"interrupt"`
            // cancels the current turn just like a plain-text interrupt; the supervisor then
            // starts the pending rich message as its next run (`trigger:"interrupt"`).
            let rich_mode = match mode {
                MessageMode::Interrupt => "interrupt",
                MessageMode::Queue => "queue",
            };
            push_pending_rich(&slot, message, client_id, rich_mode);
            if mode == MessageMode::Interrupt {
                slot.cancel.store(true, Ordering::SeqCst);
            }
            if let Some(model) = requested_model {
                coord.pending_model = Some(model);
            }
            if let Some(level) = reasoning_effort {
                coord.pending_effort = Some(level);
            }
            drop(coord);
            return Json(json!({ "accepted": "queued", "session_id": id })).into_response();
        }
        match mode {
            MessageMode::Queue => {
                enqueue_queued_message(&slot, expanded_plain, client_id).await;
                // Applied at the next run start.
                if let Some(model) = requested_model {
                    coord.pending_model = Some(model);
                }
                if let Some(level) = reasoning_effort {
                    coord.pending_effort = Some(level);
                }
            }
            MessageMode::Interrupt => {
                coord.interrupts.push_back(InterruptMessage {
                    content: expanded_plain,
                    model: requested_model,
                    reasoning_effort,
                    client_id,
                });
                slot.cancel.store(true, Ordering::SeqCst);
            }
        }
        drop(coord);
        return Json(json!({ "accepted": "queued", "session_id": id })).into_response();
    }

    // Idle: prepare the context and expanded prompt while holding `coord`, then set the
    // slot flags only immediately before spawning the supervisor. The slow awaits (slash
    // expansion including embedded shell commands) already happened before `coord` was
    // acquired; `PendingIdleRun` restores the context/clears the flags if the request is
    // cancelled or fails before `spawn_supervisor`.
    let existing = { slot.ctx.lock().await.take() };
    let ctx = match existing {
        Some(ctx) => ctx,
        None => match build_context(&state, &id, &slot) {
            Ok(ctx) => ctx,
            Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
        },
    };
    let mut pending = PendingIdleRun {
        slot: Arc::clone(&slot),
        ctx: Some(ctx),
        flags_set: false,
        committed: false,
    };
    let rich_user_event = rich_message
        .as_ref()
        .and_then(super::runner::user_message_event_from_param);
    {
        let ctx = pending.ctx.as_mut().expect("pending run context");
        configure_ctx(&state, &id, &slot, ctx);
        // Apply hot-reloaded runtime settings to a reused context before this run's explicit
        // per-request overrides (which must win for this session).
        sync_ctx_with_runtime_config(&state, &slot, ctx);
        // Session overrides stay on the slot's in-memory context so subsequent turns keep them.
        apply_effort_override(ctx, reasoning_effort);
        if let Some(model) = requested_model.as_deref() {
            if let Err(err) = apply_model_override(ctx, model) {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, err);
            }
        }
        if let Some(message) = rich_message.take() {
            // A brand-new user turn starts a fresh task; clear a fully-completed plan before
            // the new run so a stale checklist does not linger in the console.
            clear_completed_plan_for_new_turn(&state, &id, &slot);
            ctx.begin_user_turn_param(message);
        } else {
            clear_completed_plan_for_new_turn(&state, &id, &slot);
            ctx.begin_user_turn(expanded_plain);
        }
    }
    let spec = match rich_user_event {
        Some(event) => super::runner::user_run_spec_with_message(client_id, event),
        None => user_run_spec(client_id),
    };
    let ctx = pending.ctx.take().expect("pending run context");
    slot.active.store(true, Ordering::SeqCst);
    slot.cancel.store(false, Ordering::SeqCst);
    slot.running.store(true, Ordering::SeqCst);
    pending.flags_set = true;
    drop(coord);
    if let Some(model) = requested_model.as_deref() {
        // BUG-42: persist the session-level model override (or clear it when switching back
        // to the configured default) so rebuilt contexts and the context meter stay truthful.
        super::runner::persist_session_model_override(&state, &id, Some(model));
    }
    spawn_supervisor(
        Arc::clone(&state),
        id.clone(),
        Arc::clone(&slot),
        ctx,
        Some(spec),
    );
    pending.committed = true;
    Json(json!({ "accepted": "started", "session_id": id })).into_response()
}

/// A brand-new user turn starts a fresh task: drop the previous plan when every step was
/// already completed so a stale checklist does not linger in the console. Plans that still
/// have pending / in_progress steps are kept until the agent replaces them via `update_plan`.
fn clear_completed_plan_for_new_turn(state: &WebState, id: &str, slot: &super::SessionSlot) {
    let Some(existing) = crate::plan::load_plan(&state.session_dir, id) else {
        return;
    };
    if existing.items.is_empty()
        || !existing
            .items
            .iter()
            .all(|item| item.status == crate::plan::PlanStatus::Completed)
    {
        return;
    }
    if let Err(err) = crate::plan::delete_plan(&state.session_dir, id) {
        tracing::warn!(session_id = %id, %err, "failed to clear completed session plan");
        return;
    }
    slot.events.publish(json!({
        "type": "plan",
        "items": [],
        "updated_at_ms": crate::plan::now_ms(),
    }));
}

/// Ensure a session has `.meta.json` before its first web run:
/// * brand-new sessions (no transcript yet, or an empty transcript) get fresh metadata with
///   `title_auto: false` so the supervisor auto-titles after the first completed run;
/// * pre-existing sessions without metadata get derived metadata with `title_auto: true`
///   (and `title_user_messages: 0`) so older conversations keep their fallback title
///   until one refresh on their next successful user run.
/// Existing metadata (including fork or renamed metadata) is never overwritten.
pub(crate) fn ensure_initial_meta_before_first_run(
    state: &WebState,
    id: &str,
    first_text: &str,
    has_attachments: bool,
    project_id_override: Option<&str>,
) -> Result<(), String> {
    let override_project = project_id_override
        .map(str::trim)
        .filter(|project_id| !project_id.is_empty())
        .and_then(|project_id| state.projects.get(project_id));
    // Existing metadata (including project-created, renamed or forked meta) is preserved:
    // `project_id` / `cwd` are never overwritten; only missing values are filled and a
    // brand-new project-created session gets its initial title derived from the first turn.
    let transcript_existed_nonempty = session::transcript_path(&state.session_dir, id)
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|text| text.lines().any(|line| !line.trim().is_empty()));
    if let Some(mut meta) = session_meta::load(&state.session_dir, id) {
        let changed = prepare_existing_meta(
            state,
            &mut meta,
            override_project.as_ref(),
            first_text,
            has_attachments,
            transcript_existed_nonempty,
        );
        if changed {
            let _guard = super::lock_meta_io();
            if let Some(mut latest) = session_meta::load(&state.session_dir, id) {
                if prepare_existing_meta(
                    state,
                    &mut latest,
                    override_project.as_ref(),
                    first_text,
                    has_attachments,
                    transcript_existed_nonempty,
                ) {
                    session_meta::save(&state.session_dir, &latest)?;
                }
            } else {
                session_meta::save(&state.session_dir, &meta)?;
            }
        }
        return Ok(());
    }
    let project = override_project
        .clone()
        .or_else(|| state.projects.default_project());
    let mut meta = if !transcript_existed_nonempty {
        let visible = user_visible_text(first_text).unwrap_or_default();
        let title = if has_attachments && visible.trim().is_empty() {
            DEFAULT_TITLE.to_string()
        } else {
            session_meta::title_from_text(&visible)
        };
        let cwd = project
            .as_ref()
            .map(|project| project.cwd.trim().to_string())
            .filter(|cwd| !cwd.is_empty())
            .unwrap_or_else(|| state.cwd.to_string_lossy().into_owned());
        session_meta::SessionMeta::fresh(id, title, cwd)
            .with_project_id(project.map(|project| project.id.clone()))
            .with_engagement_mode(state.config_snapshot().engagement_mode)
    } else {
        let messages = session::load_session_tolerant(&state.session_dir, id).unwrap_or_default();
        let visible = visible_messages_for_text(&messages);
        let mut derived = session_meta::load_or_derive(&state.session_dir, id, &visible);
        if let Some(project) = &project {
            if derived.project_id.is_none() {
                derived.project_id = Some(project.id.clone());
            }
            if derived.cwd.trim().is_empty() {
                derived.cwd = project.cwd.clone();
            }
        }
        if derived.cwd.trim().is_empty() {
            derived.cwd = state.cwd.to_string_lossy().into_owned();
        }
        derived
    };
    let _guard = super::lock_meta_io();
    // Re-check under the lock so a concurrent rename/auto-title/session-create is never
    // overwritten; if another writer won, only fill missing fields.
    if let Some(mut latest) = session_meta::load(&state.session_dir, id) {
        if fill_session_meta_defaults(state, &mut latest, override_project.as_ref()) {
            session_meta::save(&state.session_dir, &latest)?;
        }
        return Ok(());
    }
    let _ = fill_session_meta_defaults(state, &mut meta, override_project.as_ref());
    session_meta::save(&state.session_dir, &meta)
}

/// Prepare an existing meta before a run: fill missing defaults and, for a brand-new session
/// created via the project API (default title, `title_auto: false`, no transcript yet),
/// derive the initial title from the first turn. Never overwrites valid `project_id`/`cwd`
/// or an existing/custom title.
fn prepare_existing_meta(
    state: &WebState,
    meta: &mut session_meta::SessionMeta,
    override_project: Option<&crate::projects::Project>,
    first_text: &str,
    has_attachments: bool,
    transcript_existed_nonempty: bool,
) -> bool {
    let mut changed = fill_session_meta_defaults(state, meta, override_project);
    if !transcript_existed_nonempty
        && !meta.custom_title
        && !meta.title_auto
        && meta.title.trim() == DEFAULT_TITLE
    {
        let visible = user_visible_text(first_text).unwrap_or_default();
        let title = if has_attachments && visible.trim().is_empty() {
            DEFAULT_TITLE.to_string()
        } else {
            session_meta::title_from_text(&visible)
        };
        if !title.trim().is_empty() && title != meta.title {
            meta.title = title;
            changed = true;
        }
    }
    changed
}

/// Fill `project_id` and `cwd` on `meta` only when missing/invalid; never overwrites valid
/// values written at session creation (or an explicit project id / cwd).
fn fill_session_meta_defaults(
    state: &WebState,
    meta: &mut session_meta::SessionMeta,
    override_project: Option<&crate::projects::Project>,
) -> bool {
    let mut changed = false;
    let has_valid_project = meta
        .project_id
        .as_deref()
        .is_some_and(|project_id| state.projects.get(project_id).is_some());
    if !has_valid_project {
        let project = override_project
            .cloned()
            .or_else(|| state.projects.default_project());
        if let Some(project) = project {
            meta.project_id = Some(project.id);
            changed = true;
        }
    }
    if meta.cwd.trim().is_empty() {
        let cwd = override_project
            .map(|project| project.cwd.trim().to_string())
            .filter(|cwd| !cwd.is_empty())
            .or_else(|| {
                meta.project_id
                    .as_deref()
                    .and_then(|project_id| state.projects.get(project_id))
                    .map(|project| project.cwd.trim().to_string())
                    .filter(|cwd| !cwd.is_empty())
            })
            .unwrap_or_else(|| state.cwd.to_string_lossy().into_owned());
        meta.cwd = cwd;
        changed = true;
    }
    changed
}

/// Map one [`AgentEvent`] to its JSON object (the SSE `data:` payload). Subagent events reuse
/// this same mapping for their nested `event` field.
pub(crate) fn event_to_json(event: &AgentEvent) -> Value {
    match event {
        AgentEvent::ThinkingDelta { turn, text } => {
            json!({"type": "thinking_delta", "turn": turn, "text": text})
        }
        AgentEvent::TextDelta { turn, text } => {
            json!({"type": "text_delta", "turn": turn, "text": text})
        }
        AgentEvent::SubagentEvent {
            parent_tool_use_id,
            agent_name,
            agent_id,
            event,
        } => json!({
            "type": "subagent_event",
            "parent_tool_use_id": parent_tool_use_id,
            "agent_name": agent_name,
            "agent_id": agent_id,
            "event": event_to_json(event),
        }),
        AgentEvent::AssistantMessage(turn) => {
            let tool_uses: Vec<Value> = turn
                .tool_uses
                .iter()
                .map(|tool_use| {
                    json!({
                        "id": tool_use.id,
                        "name": tool_use.name,
                        "input": tool_use.input,
                    })
                })
                .collect();
            json!({
                "type": "assistant_message",
                "turn": turn.turn,
                "stop_reason": turn.stop_reason,
                "text": turn.text,
                "thinking": turn.thinking,
                "tool_uses": tool_uses,
                "usage": usage_to_json(turn.usage),
            })
        }
        AgentEvent::ToolUseStart {
            turn,
            id,
            name,
            input,
        } => json!({
            "type": "tool_use_start",
            "turn": turn,
            "id": id,
            "name": name,
            "input": input,
        }),
        AgentEvent::ToolResult {
            turn,
            id,
            name,
            summary,
            is_error,
            duration_ms,
            content,
        } => json!({
            "type": "tool_result",
            "turn": turn,
            "id": id,
            "name": name,
            "summary": summary,
            "is_error": is_error,
            "duration_ms": duration_ms,
            "content": content,
        }),
        AgentEvent::ModelAnomalyWarning {
            turn,
            category,
            severity,
            observed_count,
            threshold,
            tool_name,
            tool_call_id,
            warning_injected,
            message,
        } => json!({
            "type": "model_anomaly_warning",
            "turn": turn,
            "category": category,
            "severity": severity,
            "observed_count": observed_count,
            "threshold": threshold,
            "tool_name": tool_name,
            "tool_call_id": tool_call_id,
            "warning_injected": warning_injected,
            "message": message,
        }),
        AgentEvent::TurnDone(done) => json!({
            "type": "turn_done",
            "turns": done.turns,
            "stop_reason": done.stop_reason,
            "usage": usage_to_json(done.usage),
        }),
        AgentEvent::Error { turn, message } => {
            json!({"type": "error", "turn": turn, "message": message})
        }
        AgentEvent::InboxMessage { text } => {
            json!({"type": "user_message", "text": text, "source": "queued"})
        }
        AgentEvent::PlanUpdate { plan } => json!({
            "type": "plan",
            "items": plan.items,
            "updated_at_ms": plan.updated_at_ms,
        }),
        AgentEvent::TopologyUpdate { topology } => json!({
            "type": "topology",
            "title": topology.title,
            "nodes": topology.nodes,
            "edges": topology.edges,
            "updated_at_ms": topology.updated_at_ms,
        }),
        AgentEvent::LlmRetry {
            attempt,
            max_attempts,
            delay_ms,
            reason,
            model,
            phase,
        } => {
            let reason: String = if reason.chars().count() > 200 {
                reason.chars().take(200).collect()
            } else {
                reason.clone()
            };
            json!({
                "type": "llm_retry",
                "attempt": attempt,
                "max_attempts": max_attempts,
                "delay_ms": delay_ms,
                "reason": reason,
                "model": model,
                "phase": phase,
            })
        }
    }
}

fn usage_to_json(usage: crate::core::UsageTotals) -> Value {
    json!({
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cache_read_input_tokens": usage.cache_read_input_tokens,
        "cache_creation_input_tokens": usage.cache_creation_input_tokens,
    })
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/abort
// ---------------------------------------------------------------------------

async fn abort_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    let slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    // Serialize with deletion's idle→deleted transition under `coord`: an abort arriving
    // while/after the session is deleted observes `deleted` and answers 404 instead of
    // reporting success against a tombstone. Unknown/idle ids keep the compatibility
    // `200 {"ok":true,"was_running":false}` contract.
    let Some(slot) = slot else {
        return Json(json!({ "ok": true, "was_running": false })).into_response();
    };
    let coord = slot.coord.lock().await;
    if slot.is_deleted() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let was_running = slot.running.load(Ordering::SeqCst);
    if was_running {
        slot.cancel.store(true, Ordering::SeqCst);
        // Wake any tool waiting for interactive approval so the cancelled run can finish
        // promptly instead of waiting for the approval timeout.
        state.approvals.cancel_session(&id);
    }
    drop(coord);
    Json(json!({ "ok": true, "was_running": was_running })).into_response()
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/permission
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PermissionDecisionRequest {
    request_id: String,
    decision: String,
}

/// Resolve one pending `permission_request` for session `id`.
///
/// Body: `{"request_id": "<id from the SSE event>", "decision": "allow" | "allow_session" |
/// "deny"}`. Returns `200 {"ok": true, "session_id", "request_id", "decision", "tool_name"}`;
/// `400` for a malformed body/decision; `404` for an unknown request id (or a request that
/// belongs to another session); `409` when the request already expired/timed out, was
/// cancelled, or was already resolved. `allow_session` remembers the request's session key
/// (tool + normalized subject) for the rest of the session.
async fn resolve_permission(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    payload: Result<Json<PermissionDecisionRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    let Json(body) = match payload {
        Ok(json) => json,
        Err(rejection) => return json_error(StatusCode::BAD_REQUEST, rejection.body_text()),
    };
    let request_id = body.request_id.trim();
    if request_id.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "request_id must not be empty");
    }
    let decision = match ApprovalDecision::parse(&body.decision) {
        Some(decision) => decision,
        None => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid decision (expected `allow`, `allow_session` or `deny`)",
            );
        }
    };
    if session_slot_deleted(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    match state.approvals.resolve(&id, request_id, decision) {
        Ok(resolved) => Json(json!({
            "ok": true,
            "session_id": id,
            "request_id": request_id,
            "decision": resolved.decision.as_str(),
            "tool_name": resolved.request.tool_name,
        }))
        .into_response(),
        Err(ApprovalResolveError::NotFound) => {
            json_error(StatusCode::NOT_FOUND, "permission request not found")
        }
        Err(ApprovalResolveError::ExpiredOrResolved) => json_error(
            StatusCode::CONFLICT,
            "permission request expired or already resolved",
        ),
    }
}

// ---------------------------------------------------------------------------
// GET /api/sessions/{id}/approvals (recover still-pending approval cards)
// ---------------------------------------------------------------------------

fn pending_approvals_json(state: &WebState, session_id: &str) -> Value {
    let items: Vec<Value> = state
        .approvals
        .pending_requests(session_id)
        .into_iter()
        .map(|item| {
            json!({
                "request_id": item.request_id,
                "session_id": item.session_id,
                "tool_name": item.tool_name,
                "reason": item.reason,
                "summary": item.summary,
                "expires_at_ms": item.expires_at_ms,
            })
        })
        .collect();
    Value::Array(items)
}

/// List every still-pending permission approval request for session `id`. Lets clients that
/// refreshed, switched sessions, or reconnected after dropping SSE rebuild approval cards.
async fn get_pending_approvals(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    if !session_exists(&state, &id) || session_slot_deleted(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    Json(json!({
        "session_id": id,
        "pending_approvals": pending_approvals_json(&state, &id),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /api/sessions/{id}/events (session-level SSE, across runs)
// ---------------------------------------------------------------------------

/// Build one SSE frame (`id: <seq>` + `data: <json>`) from a stored event.
fn sse_event_frame(value: &Value) -> Option<(u64, Event)> {
    let seq = value.get("seq").and_then(Value::as_u64)?;
    let event = Event::default().id(seq.to_string()).data(value.to_string());
    Some((seq, event))
}

/// Whether `id` refers to an existing session: a persisted transcript or metadata file, or an
/// already-running in-memory slot. Used to reject forged ids without creating a slot.
pub(super) fn session_exists(state: &WebState, id: &str) -> bool {
    let has_transcript = session::transcript_path(&state.session_dir, id)
        .ok()
        .is_some_and(|path| path.is_file());
    if has_transcript || session_meta::load(&state.session_dir, id).is_some() {
        return true;
    }
    let sessions = state
        .sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    sessions.get(id).is_some_and(|slot| !slot.is_deleted())
}

/// Session-level event stream. Every connection starts with a `hello` frame carrying the
/// server process `epoch` and known `last_seq` (plus `reset: true` when the client's `since`
/// is ahead of the server's log or its `epoch` query differs, indicating a restart). With
/// `?since=<seq>` buffered events with `seq > since` are replayed before live events; without
/// `since` only live events follow the hello frame. Every event frame carries `id: <seq>`.
///
/// Reset contract: when the requested `since` falls behind the retained ring buffer (an
/// unrecoverable gap in the initial replay) the server sends `hello {reset:true,last_seq}`
/// and immediately closes the stream; clients reconcile with `GET /api/sessions/{id}` and
/// reconnect with `?since=<last_seq>` (or without `since`). A lagging broadcast receiver
/// tries to recover from the ring buffer and replay only a contiguous suffix; if the gap is
/// unrecoverable it likewise sends a mid-stream `hello {reset:true,last_seq,skipped}` and
/// closes the stream (it never mixes a recovered suffix into a non-contiguous timeline). A
/// dropped client closes the forwarder promptly via [`mpsc::Sender::closed`].
async fn session_events(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    let since = match query.get("since") {
        None => None,
        Some(raw) => match raw.trim().parse::<u64>() {
            Ok(value) => Some(value),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid since `{raw}` (expected a non-negative integer)"),
                );
            }
        },
    };
    if !session_exists(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    // Creating the slot also kicks off its task watcher (initial `tasks` snapshot).
    let slot = state.slot(&id);
    if slot.is_deleted() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    // Subscribe before reading the replay snapshot; dedupe by sequence below.
    let mut rx = slot.events.subscribe();
    let (server_last_seq, replay, replay_contiguous) = slot.events.snapshot_since_checked(since);
    let epoch = super::events::process_epoch();
    let client_epoch = query
        .get("epoch")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    // A replay missing control events after `since` (evicted past the ring capacity) is an
    // unrecoverable gap. Evicted streaming deltas alone never flag reset: assistant messages
    // and snapshot reconciliation carry full turn text, and control events stay protected.
    let replay_gap = !replay_contiguous;
    let reset = since.is_some_and(|seq| seq > server_last_seq)
        || client_epoch.is_some_and(|client| client != epoch)
        || replay_gap;
    let mut hello = json!({
        "type": "hello",
        "epoch": epoch,
        "last_seq": server_last_seq,
    });
    if reset {
        hello["reset"] = json!(true);
    }
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(256);
    // Queue the hello frame first so clients always see it before any replay/live event.
    let _ = out_tx.try_send(Ok(Event::default().data(hello.to_string())));
    if replay_gap {
        // Unrecoverable initial gap: close the stream after the reset hello so the client
        // reconnects from `last_seq` and reconciles full history instead of stitching a
        // non-contiguous suffix onto its local timeline.
        tracing::debug!(session_id = %id, "session event replay gap; closing stream for reconnect");
        drop(out_tx);
        return Sse::new(ReceiverStream::new(out_rx))
            .keep_alive(KeepAlive::default())
            .into_response();
    }
    let events_log = std::sync::Arc::clone(&slot.events);
    tokio::spawn(async move {
        // Emit the replay in order, then skip live events already covered by it; brand-new
        // live events are always delivered (even when `since` is ahead of the server).
        let mut last_seq = 0u64;
        let emit = |value: Value, last_seq: &mut u64| -> Option<Result<Event, Infallible>> {
            let Some((seq, event)) = sse_event_frame(&value) else { return None };
            if seq <= *last_seq {
                return None;
            }
            *last_seq = seq;
            Some(Ok(event))
        };
        for value in replay {
            if let Some(item) = emit(value, &mut last_seq)
                && out_tx.send(item).await.is_err()
            {
                return;
            }
        }
        loop {
            tokio::select! {
                biased;
                // Client disconnected: stop promptly even when no events are arriving.
                _ = out_tx.closed() => return,
                result = rx.recv() => match result {
                    Ok(value) => {
                        if let Some(item) = emit(value, &mut last_seq)
                            && out_tx.send(item).await.is_err()
                        {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        // Recover missed control events from the session ring buffer.
                        // Evicted streaming deltas are skipped (assistant_message / snapshot
                        // reconciliation carries full text); only an evicted *control* event
                        // is an unrecoverable gap that requires a reset.
                        tracing::debug!(session_id = %id, skipped, "session event subscriber lagged; checking ring buffer");
                        let (recovered, contiguous) = events_log.replay_since_checked(last_seq);
                        if !contiguous {
                            // Send a mid-stream `hello` with `reset: true`, then close the
                            // stream: the client reconnects from `last_seq` and reconciles full
                            // history via `GET /api/sessions/{id}`. Delivering only the suffix
                            // would leave a permanent hole in the client's timeline.
                            let reset_frame = json!({
                                "type": "hello",
                                "epoch": super::events::process_epoch(),
                                "last_seq": events_log.last_seq(),
                                "reset": true,
                                "skipped": skipped,
                            });
                            let _ = out_tx
                                .send(Ok(Event::default().data(reset_frame.to_string())))
                                .await;
                            return;
                        }
                        for value in recovered {
                            if let Some(item) = emit(value, &mut last_seq)
                                && out_tx.send(item).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                },
            }
        }
    });
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

// ---------------------------------------------------------------------------
// GET /api/sessions/{id}/tasks
// ---------------------------------------------------------------------------

/// Serialize one background task for the tasks endpoint (`result` is omitted on purpose:
/// clients read the full report from the transcript endpoint).
pub(crate) fn task_to_json(task: &TaskState) -> Value {
    json!({
        "id": task.id,
        "kind": task.kind,
        "status": task.status.as_str(),
        "description": task.description,
        "agent_type": task.agent_type,
        "model": task.model,
        "started_at": task.start_time,
        "ended_at": task.end_time,
        "duration_ms": task.duration_ms,
        "elapsed_ms": task.elapsed_ms(),
        "turns": task.turns,
        "input_tokens": task.input_tokens,
        "output_tokens": task.output_tokens,
        "pid": task.pid,
        "error": task.error,
    })
}

/// The full task list in the shape shared by `GET /api/sessions/{id}/tasks` and the `tasks`
/// session event.
pub(crate) fn tasks_to_json(tasks: &crate::tasks::TaskRegistry) -> Vec<Value> {
    tasks.list().iter().map(task_to_json).collect()
}

/// List the session's background tasks in registration order. Reads the slot's persistent
/// registry directly, so it works while a run is in progress (`slot.ctx` is `None` then) and
/// across turns. An invalid session id is rejected; a valid id without a slot yields `[]`.
async fn session_tasks(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    let slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    let tasks: Vec<Value> = match slot {
        Some(slot) => tasks_to_json(&slot.tasks),
        None => Vec::new(),
    };
    Json(json!({ "tasks": tasks })).into_response()
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/tasks/{task_id}/stop
// ---------------------------------------------------------------------------

/// Stop one background task of a session via [`crate::tasks::TaskRegistry::kill`] (sets its
/// cancel flag; a running task transitions to `killed`). Serialized with session deletion via
/// the per-session operation lock. Unknown task → 404; invalid session or task id → 400; an
/// already terminal task answers `was_running: false` (matching the global stop endpoint for
/// live tasks). A persisted/historical task belonging to the session (no live slot) answers
/// 409 `"task is not running"` just like `POST /api/tasks/{task_id}/stop`.
async fn stop_task(
    State(state): State<Arc<WebState>>,
    Path((id, task_id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    if !is_valid_agent_id(&task_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid task id");
    }
    let op_lock = session_operation_lock(&state.session_dir, &id);
    let _op_guard = op_lock.lock().await;
    let slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    if let Some(slot) = &slot {
        if slot.is_deleted() {
            return json_error(StatusCode::NOT_FOUND, "task not found");
        }
        if let Some(task) = slot.tasks.get(&task_id) {
            let was_running = !task.status.is_terminal();
            if task.kind == crate::tasks::TaskKind::Bash {
                if let Some(flag) = &task.cancel_flag {
                    flag.store(true, Ordering::SeqCst);
                }
                if was_running {
                    crate::tools::task_stop::stop_bash_task_process(&task).await;
                }
            }
            // Sets the cooperative cancel flag and transitions non-terminal tasks to `killed`
            // (terminal tasks are left unchanged and never emit a second notification).
            let _ = slot.tasks.kill(&task_id);
            return Json(json!({ "ok": true, "was_running": was_running })).into_response();
        }
    }
    // No live task in the session slot: mirror the global endpoint for persisted tasks.
    if let Some(task) = super::tasks_api::find_historical_task(&task_id)
        && super::tasks_api::session_owner_matches(&task, Some(&id))
    {
        return json_error(StatusCode::CONFLICT, "task is not running");
    }
    json_error(StatusCode::NOT_FOUND, "task not found")
}

// ---------------------------------------------------------------------------
// GET /api/agents/{agent_id}/transcript
// ---------------------------------------------------------------------------

/// Valid subagent id: non-empty, at most 128 characters, only `[A-Za-z0-9_-]`.
fn is_valid_agent_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id.len() <= 128
        && agent_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Ownership required by `GET /api/agents/{agent_id}/transcript` (query parameters
/// `session_id` / `project_id`). At least one must be present.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct AgentTranscriptQuery {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
}

impl AgentTranscriptQuery {
    fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }

    fn project_id(&self) -> Option<&str> {
        self.project_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }
}

/// Whether one tool-result text carries a column-zero `agentId: <agent_id>` trailer. Mirrors
/// the frontend trailer parser (`web/src/lib/subagent.ts::parseAgentResult`): only column-zero
/// lines count because report bodies are indented by two spaces and cannot forge a trailer.
fn agent_result_text_names_agent(content: &str, agent_id: &str) -> bool {
    for line in content.replace("\r\n", "\n").split('\n') {
        if line.chars().next().is_none_or(|ch| ch.is_whitespace()) {
            continue;
        }
        let Some(prefix) = line.get(..8) else { continue };
        if !prefix.eq_ignore_ascii_case("agentId:") {
            continue;
        }
        let value = line[8..].trim_start_matches([' ', '\t']);
        let token = value.split(|ch: char| ch.is_whitespace() || ch == '<').next().unwrap_or("");
        if token == agent_id {
            return true;
        }
    }
    false
}

/// Whether a raw tool_result `content` value (string or array of text blocks) names `agent_id`.
fn tool_result_value_names_agent(content: Option<&Value>, agent_id: &str) -> bool {
    match content {
        Some(Value::String(text)) => agent_result_text_names_agent(text, agent_id),
        Some(Value::Array(items)) => {
            let texts: Vec<&str> = items
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect();
            !texts.is_empty() && agent_result_text_names_agent(&texts.join("\n"), agent_id)
        }
        _ => false,
    }
}

/// Whether `session_id`'s own persisted main transcript records launching `agent_id`: an
/// `agent` tool_use paired with a tool_result whose column-zero identity trailer names that
/// exact id. Used only as an ownership proof for legacy/metadata-less transcripts; free-form
/// user/model text or output from other tools can never grant access.
fn session_transcript_references_agent(state: &WebState, session_id: &str, agent_id: &str) -> bool {
    let Ok(path) = session::transcript_path(&state.session_dir, session_id) else {
        return false;
    };
    let Ok(Some((messages, _))) = load_transcript_values_lenient(&path) else {
        return false;
    };
    let mut agent_tool_use_ids: HashSet<String> = HashSet::new();
    for message in &messages {
        let role = message.get("role").and_then(Value::as_str).unwrap_or("");
        let Some(blocks) = message.get("content").and_then(Value::as_array) else {
            continue;
        };
        match role {
            "assistant" => {
                for block in blocks {
                    if block.get("type").and_then(Value::as_str) != Some("tool_use") {
                        continue;
                    }
                    let is_agent = block
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| name.eq_ignore_ascii_case(crate::prompts::TOOL_AGENT));
                    if !is_agent {
                        continue;
                    }
                    if let Some(id) = block.get("id").and_then(Value::as_str) {
                        agent_tool_use_ids.insert(id.to_string());
                    }
                }
            }
            "user" => {
                for block in blocks {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    let id = block.get("tool_use_id").and_then(Value::as_str).unwrap_or("");
                    if !agent_tool_use_ids.contains(id) {
                        continue;
                    }
                    if tool_result_value_names_agent(block.get("content"), agent_id) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Read a persisted subagent transcript (`<agent_id>.jsonl`, one raw Anthropic
/// `MessageParam` JSON object per line) and its metadata (`<agent_id>.json`).
///
/// Ownership (AGENTS.md hard constraint 6): the request must name the caller's session
/// (`?session_id=`) and/or project (`?project_id=`); the transcript is served only when its
/// recorded owner matches — a session-owned transcript requires the same `session_id`, a
/// transcript that records no session (CLI runs / pre-ownership files) falls back to the
/// `project_id` comparison. Transcripts written before ownership was recorded have neither
/// field and are attributed to the default project (the same rule legacy sessions / traffic /
/// vulnerabilities follow): readable with the default project's id, never with another
/// project's and never by a session id alone. As a safe legacy recovery path, a metadata-less
/// record (no session owner; legacy or missing metadata, or a project-only record whose
/// project matches the requesting session) is also readable when the requesting session's own
/// persisted transcript contains a server-recorded `agent` tool result naming this exact
/// `agentId`. Explicit owner metadata is never overridden.
///
/// * Invalid agent id → `400 {"error":"invalid agent id"}`;
/// * missing `session_id` and `project_id` → `400 {"error":"session_id or project_id is required"}`;
/// * owner mismatch → `404 {"error":"transcript not found"}` (indistinguishable from a missing
///   transcript, so the endpoint cannot be used to probe for other sessions' agent ids);
/// * missing transcript → `404 {"error":"transcript not found"}`;
/// * malformed JSONL line → `500 {"error":"invalid transcript line N: ..."}`;
/// * missing, unreadable or corrupt metadata → `"meta": null` (never fails the request).
///
/// Works for every persisted child: synchronous subagents (written before `run_subagent`
/// returns) and completed/killed background subagents.
async fn agent_transcript(
    State(state): State<Arc<WebState>>,
    Path(agent_id): Path<String>,
    Query(query): Query<AgentTranscriptQuery>,
) -> Response {
    if !is_valid_agent_id(&agent_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid agent id");
    }
    let session_id = query.session_id();
    let project_id = query.project_id();
    if session_id.is_none() && project_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "session_id or project_id is required",
        );
    }
    // When both are supplied, the session must belong to the named project: unknown project
    // -> 400, foreign project -> 403 (the transcript's own owner check below still answers 404
    // for a mismatching transcript so agent ids cannot be probed).
    if let (Some(sid), Some(pid)) = (session_id, project_id)
        && let Err(response) = validate_session_project_scope(&state, sid, Some(pid))
    {
        return response;
    }
    // A session id must belong to an existing (not deleted) session so a caller cannot claim
    // an arbitrary session id; a project id must name an existing project.
    if session_id.is_some_and(|sid| !session_exists(&state, sid) || session_slot_deleted(&state, sid))
        || project_id.is_some_and(|pid| state.projects.get(pid).is_none())
    {
        return json_error(StatusCode::NOT_FOUND, "transcript not found");
    }
    // Pre-ownership records belong to the default project; resolve it once for the check.
    let default_project_id = state.projects.default_project_id();
    let dir = state.transcript_dir();
    // A transcript whose metadata file is missing or corrupt cannot prove a session/project
    // owner; it is treated exactly like pre-ownership metadata (both fields absent) and is
    // therefore attributed to the default project, never to a session.
    let owner = crate::agents::runtime::read_transcript_owner(&dir, &agent_id)
        .unwrap_or_default();
    let owned = if crate::agents::runtime::transcript_owned_by(
        &owner,
        session_id,
        project_id,
        default_project_id.as_deref(),
    ) {
        true
    } else if let Some(sid) = session_id {
        // Legacy / metadata-less records can be attributed through the requesting session's
        // own persisted launch record. Explicit session ownership is never overridden, and a
        // recorded project must agree with both the request and the session's effective project.
        let project_matches_request = project_id.is_none_or(|requested| {
            owner.project_id.as_deref().is_none_or(|owner_project| owner_project == requested)
        });
        let project_matches_session = owner.project_id.as_deref().is_none_or(|owner_project| {
            let meta = session_meta::load(&state.session_dir, sid);
            state.session_project_id(meta.as_ref()).as_deref() == Some(owner_project)
        });
        owner.session_id.is_none()
            && project_matches_request
            && project_matches_session
            && session_transcript_references_agent(&state, sid, &agent_id)
    } else {
        false
    };
    if !owned {
        return json_error(StatusCode::NOT_FOUND, "transcript not found");
    }
    let jsonl_path = dir.join(format!("{agent_id}.jsonl"));
    let messages = match load_transcript_values(&jsonl_path) {
        Ok(Some(messages)) => messages,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "transcript not found"),
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    let meta_path = dir.join(format!("{agent_id}.json"));
    let meta: Option<Value> = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok());
    Json(json!({
        "id": agent_id,
        "meta": meta,
        "messages": messages,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, ScriptedReply, TempDir, end_turn_reply, tool_use_reply};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::providers::{
        LlmError, LlmFactory, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback,
        ThinkingCallback,
    };
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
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
        provider: Arc<dyn LlmProvider>,
    ) -> Arc<WebState> {
        Arc::new(WebState::new(
            test_config(dir),
            provider,
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    /// Scripted provider that blocks once on its first call (to hold a session active) and
    /// serves subsequent calls immediately.
    struct BlockingProvider {
        inner: ScriptedProvider,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        calls: AtomicUsize,
    }

    impl BlockingProvider {
        fn new(replies: Vec<ScriptedReply>) -> Self {
            Self {
                inner: ScriptedProvider::new(replies),
                started: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for BlockingProvider {
        async fn stream_turn<'a>(
            &'a self,
            req: LlmTurnRequest<'a>,
            on_text: TextCallback<'a>,
            on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.started.notify_one();
                self.release.notified().await;
            }
            self.inner.stream_turn(req, on_text, on_thinking).await
        }
    }

    fn write_session_meta(state: &WebState, id: &str, cwd: Option<&std::path::Path>) -> String {
        let cwd = cwd
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| state.cwd.to_string_lossy().into_owned());
        let meta = session_meta::SessionMeta::fresh(id, "测试会话", cwd)
            .with_project_id(state.projects.default_project_id());
        session_meta::save(&state.session_dir, &meta).unwrap();
        id.to_string()
    }

    fn get_request(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn post_json_request(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    fn delete_request(uri: &str) -> Request<Body> {
        Request::builder()
            .method("DELETE")
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    /// Write a project skill whose slash expansion runs a slow shell command (creating
    /// `marker` first) so tests can cancel a POST while it is still in the slow await.
    #[cfg(unix)]
    fn write_slow_slash_skill(dir: &TempDir, marker: &std::path::Path) {
        let skill_dir = dir.path().join(".0xsy").join("skills").join("slowcmd");
        std::fs::create_dir_all(&skill_dir).unwrap();
        let body = format!(
            "---\nname: slowcmd\ndescription: slow slash command for tests\n---\n!`sh -c 'printf started > \"{}\"; sleep 1'`\n",
            marker.display()
        );
        std::fs::write(skill_dir.join("SKILL.md"), body).unwrap();
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, String) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn send_json(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let (status, body) = send(app, request).await;
        let value = serde_json::from_str(&body)
            .unwrap_or_else(|err| panic!("expected JSON body, got {err}: {body}"));
        (status, value)
    }

    #[tokio::test]
    async fn meta_agents_report_builtin_boolean_and_skills_include_js_attack_surface() {
        let dir = TempDir::new("api-meta-builtin-agents");
        let custom_dir = dir.path().join(".0xsy").join("agents");
        std::fs::create_dir_all(&custom_dir).unwrap();
        std::fs::write(
            custom_dir.join("custom.md"),
            "---\nname: custom-agent\ndescription: custom agent for meta test\n---\nCustom prompt.\n",
        )
        .unwrap();
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])));
        let app = crate::web::router(state);

        let (status, meta) = send_json(&app, get_request("/api/meta")).await;
        assert_eq!(status, StatusCode::OK, "{meta}");

        fn agent_by_name<'a>(agents: &'a [Value], name: &str) -> &'a Value {
            agents
                .iter()
                .find(|agent| agent["name"] == name)
                .unwrap_or_else(|| panic!("missing agent {name}: {agents:?}"))
        }

        let agents = meta["agents"].as_array().expect("agents array");
        for name in ["general-purpose", "explore", "research", "recon"] {
            let agent = agent_by_name(agents, name);
            assert_eq!(agent["builtin"], true, "{name} should be builtin: {agent}");
            assert!(agent["description"].is_string(), "{agent}");
        }
        for def in crate::agents::registry::builtin_agents() {
            assert_eq!(
                agent_by_name(agents, &def.name)["builtin"],
                true,
                "{} must be flagged builtin",
                def.name
            );
        }
        let custom = agent_by_name(agents, "custom-agent");
        assert_eq!(custom["builtin"], false, "custom agent must not be builtin: {custom}");
        assert!(
            custom["description"].as_str().unwrap().contains("custom agent"),
            "{custom}"
        );

        let skills = meta["skills"].as_array().expect("skills array");
        assert!(
            skills.iter().any(|skill| skill["name"] == "js-attack-surface"),
            "builtin js-attack-surface skill listed: {skills:?}"
        );
        assert!(
            skills
                .iter()
                .find(|skill| skill["name"] == "js-attack-surface")
                .is_some_and(|skill| skill["description"].as_str().is_some_and(|d| d.contains("攻击面测绘"))),
            "js-attack-surface description exposed: {skills:?}"
        );
    }

    #[tokio::test]
    async fn model_limits_endpoint_rejects_missing_and_blank_model() {
        let dir = TempDir::new("api-model-limits-blank");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])));
        let app = crate::web::router(state);
        for uri in [
            "/api/model-limits",
            "/api/model-limits?model=",
            "/api/model-limits?model=%20%20",
        ] {
            let (status, body) = send_json(&app, get_request(uri)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert_eq!(body["ok"], false, "{uri}: {body}");
            assert_eq!(body["error"], "model is required", "{uri}: {body}");
        }
    }

    #[tokio::test]
    async fn model_limits_endpoint_resolves_zcode_catalog_and_settings_sources() {
        let dir = TempDir::new("api-model-limits-sources");
        let mut cfg = test_config(&dir);
        const FLASH_MODEL: &str = "remote-magpie/x/deepseek/deepseek-v4.1-flash";
        cfg.model_limits.insert(
            FLASH_MODEL.into(),
            crate::config::ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) },
        );
        // Gateway catalog entries without metadata: ZCode fills only fields supplied by
        // specific rules (`group/deepseek1017` has no specific rule -> None/None;
        // `deepseek-v4.1-flash` has only an output-token rule -> None/384k).
        let catalog = crate::providers::parse_model_catalog(&json!({
            "data": [
                {"id": "group/deepseek1017"},
                {"id": FLASH_MODEL},
                {"id": "vendor/gw-known", "context_window": 300_000, "max_output_tokens": 16_000}
            ]
        }));
        assert_eq!(
            (catalog[0].context_window, catalog[0].max_output_tokens),
            (None, None)
        );
        assert_eq!(
            (catalog[1].context_window, catalog[1].max_output_tokens),
            (None, Some(384_000))
        );
        assert_eq!(
            (catalog[2].context_window, catalog[2].max_output_tokens),
            (Some(300_000), Some(16_000))
        );
        let expected_flat_threshold = cfg.auto_compact_threshold_tokens;
        let state = Arc::new(
            WebState::new(
                cfg,
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_models(catalog),
        );
        let app = crate::web::router(state);

        // ZCode table only (gpt-5.4 is not in the catalog nor in settings):
        // context_window 1,050,000, max_output_tokens None (reserve defaults to 20k in formula);
        // threshold = 1,050,000 - 20,000 - 13,000 = 1,017,000.
        let (status, body) =
            send_json(&app, get_request("/api/model-limits?model=gpt-5.4")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["model"], "gpt-5.4");
        assert_eq!(body["context_window"], 1_050_000);
        assert!(body["max_output_tokens"].is_null(), "{body}");
        assert_eq!(body["auto_compact_threshold"], 1_017_000);
        assert_eq!(body["source"], "zcode");

        // Gateway catalog entry with real metadata: source "catalog".
        // Threshold = 300,000 - min(16,000, 20,000) - 13,000 = 271,000.
        let (status, body) = send_json(
            &app,
            get_request("/api/model-limits?model=vendor%2Fgw-known"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["model"], "vendor/gw-known");
        assert_eq!(body["context_window"], 300_000);
        assert_eq!(body["max_output_tokens"], 16_000);
        assert_eq!(body["auto_compact_threshold"], 271_000);
        assert_eq!(body["source"], "catalog");

        // Model with neither gateway nor specific ZCode context window falls back to no_source
        // and the flat configured `auto_compact_threshold_tokens` (no fabricated 1M window).
        let (status, body) = send_json(
            &app,
            get_request("/api/model-limits?model=group%2Fdeepseek1017"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["model"], "group/deepseek1017");
        assert!(body["context_window"].is_null(), "{body}");
        assert_eq!(body["source"], "fallback");
        assert_eq!(body["auto_compact_threshold"], expected_flat_threshold);

        // Settings override wins over both the catalog entry and the ZCode table.
        // Threshold = 200,000 - min(8,192, 20,000) - 13,000 = 178,808.
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/model-limits?model={FLASH_MODEL}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["context_window"], 200_000);
        assert_eq!(body["max_output_tokens"], 8_192);
        assert_eq!(body["auto_compact_threshold"], 178_808);
        assert_eq!(body["source"], "settings");
    }

    #[test]
    fn resolve_model_limits_with_falls_back_to_no_source_without_catalog_or_zcode_match() {
        let dir = TempDir::new("api-model-limits-none");
        let mut cfg = test_config(&dir);
        cfg.auto_compact_threshold_tokens = 123_456;
        let (cw, mo, source) = resolve_model_limits_with(
            "unknown/model",
            &cfg,
            &[],
            |_| -> Option<crate::providers::ModelRuleLimits> { None },
        );
        assert_eq!((cw, mo, source), (None, None, "fallback"));
        assert_eq!(
            model_auto_compact_threshold("unknown/model", &cfg, cw, mo),
            123_456,
            "no context window falls back to the flat configured threshold"
        );
    }

    #[test]
    fn resolve_model_limits_falls_through_catalog_entry_without_context_window() {
        let dir = TempDir::new("api-model-limits-fallthrough");
        let cfg = test_config(&dir);
        let catalog = vec![ModelCatalogEntry {
            id: "empty/meta".into(),
            provider: "empty".into(),
            display_name: "meta".into(),
            reasoning_levels: vec!["none".into()],
            context_window: None,
            max_output_tokens: Some(5_000),
        }];
        let (cw, mo, source) = resolve_model_limits_with("empty/meta", &cfg, &catalog, |_| {
            Some(crate::providers::ModelRuleLimits {
                context_window: Some(123_456),
                max_output_tokens: Some(6_543),
            })
        });
        assert_eq!((cw, mo, source), (Some(123_456), Some(6_543), "zcode"));
    }

    async fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if condition() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn wait_for_done_count(state: &Arc<WebState>, id: &str, count: usize) -> Vec<Value> {
        let ok = wait_until(
            || {
                state
                    .slot(id)
                    .events
                    .replay_since(0)
                    .iter()
                    .filter(|event| event["type"] == "done")
                    .count()
                    >= count
            },
            Duration::from_secs(5),
        )
        .await;
        let log = state.slot(id).events.replay_since(0);
        assert!(ok, "timed out waiting for {count} done events: {log:?}");
        log
    }

    struct AttachmentCleanup(PathBuf);
    impl Drop for AttachmentCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn rich_interrupt_cancels_current_run_and_starts_attachment_turn_next() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("api-rich-interrupt").await;
        let dir = TempDir::new("api-rich-interrupt");
        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("cancelled reply"),
            end_turn_reply("rich reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "rich-int-sess", None);

        let att_dir = session_meta::attachments_root_dir().join(&id);
        std::fs::create_dir_all(&att_dir).unwrap();
        let _cleanup = AttachmentCleanup(att_dir.clone());
        std::fs::write(att_dir.join("att1"), b"hello attachment").unwrap();

        // Start a run that blocks inside the provider.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "long initial task"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started");
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("initial run never reached provider");

        // Attachment + mode interrupt while busy: queued as a rich interrupt AND cancels the
        // current run just like a plain-text interrupt.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({
                    "content": "look at this",
                    "mode": "interrupt",
                    "client_id": "rich-int-1",
                    "attachments": [{
                        "id": "att1",
                        "filename": "note.txt",
                        "media_type": "text/plain"
                    }]
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "queued", "{body}");
        assert!(
            state.slot(&id).cancel.load(Ordering::SeqCst),
            "rich interrupt must set the current run's cancel flag"
        );
        provider.release.notify_one();

        let log = wait_for_done_count(&state, &id, 2).await;
        let dones: Vec<&Value> = log.iter().filter(|e| e["type"] == "done").collect();
        assert_eq!(dones[0]["cancelled"], true, "{log:?}");
        assert_eq!(dones[1]["ok"], true, "{log:?}");
        let starts: Vec<&Value> = log
            .iter()
            .filter(|e| e["type"] == "run_start")
            .collect();
        assert_eq!(starts.len(), 2, "{log:?}");
        assert_eq!(starts[0]["trigger"], "user");
        assert_eq!(starts[1]["trigger"], "interrupt");
        assert_eq!(starts[1]["client_id"], "rich-int-1");

        let seen = provider.inner.seen();
        assert!(seen.len() >= 2, "expected initial + rich interrupt runs: {}", seen.len());
        let second = seen[1].messages.to_string();
        assert!(second.contains("look at this"), "{second}");
        assert!(second.contains("[附件] note.txt"), "{second}");
        assert!(
            !second.contains("long initial task"),
            "interrupt must replace the cancelled prompt: {second}"
        );
    }

    #[tokio::test]
    async fn session_detail_reports_running_without_creating_slots() {
        let dir = TempDir::new("api-session-running");
        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "run-detail-sess", None);
        let meta_only = write_session_meta(&state, "meta-only-sess", None);

        // Detail of a meta-only session must not create a runtime slot.
        let (status, detail) = send_json(
            &app,
            get_request(&format!("/api/sessions/{meta_only}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["running"], false);
        assert!(
            !state
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&meta_only),
            "GET session detail must not create a slot"
        );

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "start running"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("run never reached provider");

        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["running"], true, "running session detail: {detail}");

        provider.release.notify_one();
        wait_for_done_count(&state, &id, 1).await;
        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["running"], false, "idle session detail: {detail}");
    }

    #[tokio::test]
    async fn message_content_over_limit_returns_chinese_413() {
        let dir = TempDir::new("api-content-limit");
        let provider = Arc::new(ScriptedProvider::new(vec![]));
        let state = state_with(&dir, provider);
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "limit-sess", None);
        let expected_error = format!("消息内容过长（上限 {MAX_MESSAGE_CONTENT_CHARS} 字符）");

        // Just over the character limit (body still below axum's 2 MiB default).
        let content = "a".repeat(MAX_MESSAGE_CONTENT_CHARS + 1);
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": content}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert_eq!(body, json!({"error": expected_error}));

        // Far over the limit (> 2 MiB body): the body-limit extractor rejection is mapped to
        // the same readable Chinese error instead of the English axum rejection text.
        let huge = "b".repeat(2_200_000);
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": huge}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert_eq!(body, json!({"error": expected_error}));

        assert!(
            !state
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&id),
            "oversized messages must be rejected before creating a slot"
        );
    }

    #[tokio::test]
    async fn queue_branch_slash_expansion_uses_session_effective_cwd() {
        let dir = TempDir::new("api-queue-slash");
        let project_cwd = dir.path().join("project-a");
        let skill_dir = project_cwd.join(".0xsy").join("skills").join("greet");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: greet\ndescription: project greet skill\n---\nHello from project skill: $ARGUMENTS\n",
        )
        .unwrap();

        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("first reply"),
            end_turn_reply("skill reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "queue-slash-sess", Some(&project_cwd));

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "long initial task"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("initial run never reached provider");

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "/greet world"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "queued", "{body}");
        provider.release.notify_one();

        wait_for_done_count(&state, &id, 2).await;
        let seen = provider.inner.seen();
        assert!(seen.len() >= 2, "expected initial + queued run: {}", seen.len());
        let queued_request = seen[1].messages.to_string();
        assert!(
            queued_request.contains("Hello from project skill: world"),
            "queued slash command must expand using the session project cwd: {queued_request}"
        );
        assert!(
            !queued_request.contains("/greet world"),
            "raw slash command should have been expanded: {queued_request}"
        );
    }

    #[tokio::test]
    async fn corrupt_transcript_detail_degrades_to_recovered_messages_with_marker() {
        let dir = TempDir::new("api-corrupt-detail");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])));
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "corrupt-detail-sess", None);
        let path = session::transcript_path(&state.session_dir, &id).unwrap();
        std::fs::write(
            &path,
            concat!(
                "{\"role\":\"user\",\"content\":\"recoverable prompt\"}\n",
                "{not valid json\n",
                "{\"role\":\"assistant\",\"content\":\"recoverable reply\"}\n"
            ),
        )
        .unwrap();

        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "corrupt transcript must degrade, not 500: {detail}");
        assert_eq!(detail["corrupt"], true);
        assert_eq!(detail["transcript_corrupt"], true);
        assert!(detail["warning"].is_string(), "{detail}");
        assert_eq!(
            detail["messages"].as_array().unwrap().len(),
            2,
            "valid lines are recovered: {detail}"
        );
        assert_eq!(detail["title"], "测试会话");

        // A fully corrupt transcript without metadata still answers 200 with empty messages.
        let all_corrupt = "all-corrupt-sess";
        std::fs::write(
            session::transcript_path(&state.session_dir, all_corrupt).unwrap(),
            "{broken\nstill broken\n",
        )
        .unwrap();
        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{all_corrupt}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["corrupt"], true);
        assert_eq!(detail["messages"], json!([]));
        assert_eq!(detail["title"], DEFAULT_TITLE);
    }

    #[tokio::test]
    async fn continue_while_active_returns_conflict_without_injecting_prompt() {
        let dir = TempDir::new("api-continue-active");
        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("first reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "continue-active-sess", None);

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "first question"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("initial run never reached provider");

        // POST /continue while the session is active is rejected with 409: it must never
        // inject CONTINUE_PROMPT into the active tool loop or queue a synthetic run.
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/sessions/{id}/continue"))
            .body(Body::empty())
            .unwrap();
        let (status, body) = send_json(&app, request).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body["error"].as_str().is_some_and(|err| err.contains("running")), "{body}");
        let slot = state.slot(&id);
        assert!(slot.inbox.lock().await.is_empty(), "no inbox prompt may be injected");
        assert!(
            slot.queued_meta
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "no queued metadata may be added"
        );
        assert!(slot.coord.lock().await.interrupts.is_empty());
        assert!(!slot.cancel.load(Ordering::SeqCst), "continue must not cancel the active run");
        provider.release.notify_one();

        let log = wait_for_done_count(&state, &id, 1).await;
        assert!(
            !log.iter()
                .any(|e| e["type"] == "run_start" && e["trigger"] == "continuation"),
            "rejected continue must not drive a continuation run: {log:?}"
        );
        assert!(
            !log.iter().any(|e| {
                e["type"] == "user_message"
                    && e["text"]
                        .as_str()
                        .is_some_and(|text| text.trim() == session_meta::CONTINUE_PROMPT)
            }),
            "CONTINUE_PROMPT must never be published as a user_message event: {log:?}"
        );
        let seen = provider.inner.seen();
        assert_eq!(seen.len(), 1, "only the initial run may reach the provider: {seen:?}");
        assert!(
            !seen[0].messages.to_string().contains(session_meta::CONTINUE_PROMPT),
            "the active run must not receive the synthetic continue prompt"
        );
    }

    #[tokio::test]
    async fn failed_model_override_restores_context_and_clears_busy_flags() {
        let dir = TempDir::new("api-model-override-fail");
        let primary: Arc<dyn LlmProvider> =
            Arc::new(ScriptedProvider::new(vec![end_turn_reply("unused")]));
        let factory: LlmFactory = Arc::new(|model: &str| {
            Err(LlmError::new(format!("provider unavailable for {model}")))
        });
        let state = Arc::new(
            WebState::new(
                test_config(&dir),
                Arc::clone(&primary),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_llm_factory(factory),
        );
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "override-fail-sess", None);
        let slot = state.slot(&id);
        let ctx = build_context(&state, &id, &slot).unwrap();
        assert_eq!(ctx.model, "test-model");
        *slot.ctx.lock().await = Some(ctx);

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "hello", "model": "bad-model"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!slot.is_busy(), "failed override must not leave the session busy");
        assert!(!slot.is_deleted());
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("context restored after failed override");
        assert_eq!(ctx.model, "test-model", "failed override must keep the old model");
        assert!(Arc::ptr_eq(&ctx.llm, &primary));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_idle_post_during_slow_slash_expansion_does_not_stick_busy() {
        let dir = TempDir::new("api-cancel-prep");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("normal reply"),
            end_turn_reply("title reply"),
        ]));
        let state = state_with(&dir, provider);
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "cancel-prep-sess", None);
        let marker = dir.path().join("slow-slash-started.marker");
        // Write the skill before building the context so its skill registry includes it.
        write_slow_slash_skill(&dir, &marker);
        let slot = state.slot(&id);
        let ctx = build_context(&state, &id, &slot).unwrap();
        *slot.ctx.lock().await = Some(ctx);

        let request = post_json_request(
            &format!("/api/sessions/{id}/messages"),
            json!({"content": "/slowcmd"}),
        );
        let mut fut = Box::pin(app.clone().oneshot(request));
        tokio::select! {
            result = &mut fut => panic!(
                "POST completed before cancellation: {:?}",
                result.map(|response| response.status())
            ),
            _ = async {
                while !marker.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } => {}
        }
        // Client disconnects mid-preparation: dropping the request future must release the
        // slot and restore its context.
        drop(fut);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!slot.is_busy(), "cancelled POST must not leave active/running set");
        assert!(slot.ctx.lock().await.is_some(), "context must be restored on cancellation");

        // The session must still accept and complete a normal message.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "normal message"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started", "{body}");
        let log = wait_for_done_count(&state, &id, 1).await;
        assert!(
            log.iter().any(|event| event["type"] == "done" && event["ok"] == true),
            "{log:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_waits_for_slow_first_message_then_rejects_running_session() {
        let dir = TempDir::new("api-delete-slow-post");
        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("finished"),
            end_turn_reply("title"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "delete-slow-post-sess", None);
        let marker = dir.path().join("slow-slash-delete.marker");
        write_slow_slash_skill(&dir, &marker);

        let app_post = app.clone();
        let id_post = id.clone();
        let post_task = tokio::spawn(async move {
            send_json(
                &app_post,
                post_json_request(
                    &format!("/api/sessions/{id_post}/messages"),
                    json!({"content": "/slowcmd"}),
                ),
            )
            .await
        });
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let app_delete = app.clone();
        let id_delete = id.clone();
        let mut delete_task = tokio::spawn(async move {
            send_json(&app_delete, delete_request(&format!("/api/sessions/{id_delete}"))).await
        });
        // DELETE is serialized behind the in-flight POST (still expanding the slow slash).
        let early = tokio::time::timeout(Duration::from_millis(120), &mut delete_task).await;
        assert!(early.is_err(), "DELETE must wait for the in-flight POST: {early:?}");

        let (post_status, post_body) = post_task.await.unwrap();
        assert_eq!(post_status, StatusCode::OK, "{post_body}");
        assert_eq!(post_body["accepted"], "started", "{post_body}");
        let (delete_status, delete_body) = delete_task.await.unwrap();
        assert_eq!(delete_status, StatusCode::CONFLICT, "{delete_body}");
        assert!(!state.slot(&id).is_deleted(), "running session must not be deleted");
        assert!(
            state.session_dir.join(format!("{id}.jsonl")).exists()
                || post_body.is_object(),
            "session remains alive"
        );

        // Let the blocked provider finish so the run completes normally.
        provider.release.notify_one();
        let log = wait_for_done_count(&state, &id, 1).await;
        assert!(log.iter().any(|event| event["type"] == "done" && event["ok"] == true));
    }

    #[tokio::test]
    async fn delete_and_first_post_are_serialized_and_delete_cleans_index() {
        let dir = TempDir::new("api-delete-first-post");
        let state = state_with(
            &dir,
            Arc::new(ScriptedProvider::new(vec![end_turn_reply("unused")])),
        );
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "delete-first-post-sess", None);
        session::save_session(
            &state.session_dir,
            &id,
            &[anthropic::types::messages::MessageParam::user("old")],
        )
        .unwrap();
        session::update_session_index(&state.session_dir, &state.cwd, &id).unwrap();
        assert_eq!(
            session::latest_session_for_cwd(&state.session_dir, &state.cwd).as_deref(),
            Some(id.as_str())
        );

        // Hold the per-session operation lock to force a deterministic delete-then-post
        // ordering: both requests queue behind us, delete first (FIFO).
        let lock = session_operation_lock(&state.session_dir, &id);
        let guard = lock.lock().await;

        let app_delete = app.clone();
        let id_delete = id.clone();
        let delete_task = tokio::spawn(async move {
            send_json(&app_delete, delete_request(&format!("/api/sessions/{id_delete}"))).await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let app_post = app.clone();
        let id_post = id.clone();
        let post_task = tokio::spawn(async move {
            send_json(
                &app_post,
                post_json_request(
                    &format!("/api/sessions/{id_post}/messages"),
                    json!({"content": "first message"}),
                ),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(guard);

        let (delete_status, delete_body) = delete_task.await.unwrap();
        assert_eq!(delete_status, StatusCode::OK, "{delete_body}");
        let (post_status, post_body) = post_task.await.unwrap();
        assert!(
            matches!(post_status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND),
            "post after deletion must be rejected, got {post_status}: {post_body}"
        );

        let transcript = session::transcript_path(&state.session_dir, &id).unwrap();
        let meta = session_meta::meta_path(&state.session_dir, &id);
        assert!(!transcript.exists(), "deleted transcript must stay deleted");
        assert!(!meta.exists(), "deleted meta must not be recreated");
        assert!(
            !state
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&id),
            "no slot may be recreated after deletion"
        );
        assert!(
            session::latest_session_for_cwd(&state.session_dir, &state.cwd).is_none(),
            "index.json entry for the deleted session must be cleared"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!transcript.exists() && !meta.exists(), "no files recreated later");
    }

    struct TestSseReader {
        body: Body,
        buffer: String,
    }

    impl TestSseReader {
        async fn open(app: &Router, uri: &str) -> Self {
            let response = app.clone().oneshot(get_request(uri)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
            Self { body: response.into_body(), buffer: String::new() }
        }

        async fn next_event(&mut self) -> (Option<String>, Value) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(position) = self.buffer.find("\n\n") {
                    let block: String = self.buffer.drain(..position + 2).collect();
                    let mut frame_id = None;
                    let mut data = None;
                    for line in block.lines() {
                        if let Some(value) = line.strip_prefix("id:") {
                            frame_id = Some(value.trim().to_string());
                        } else if let Some(value) = line.strip_prefix("data:") {
                            data = Some(value.trim().to_string());
                        }
                    }
                    if let Some(data) = data {
                        return (frame_id, serde_json::from_str(&data).unwrap());
                    }
                    continue;
                }
                let frame = tokio::time::timeout_at(deadline, self.body.frame())
                    .await
                    .expect("timed out waiting for SSE frame")
                    .expect("SSE stream closed before expected event")
                    .expect("SSE body frame error");
                if let Some(data) = frame.data_ref() {
                    self.buffer.push_str(&String::from_utf8_lossy(data));
                }
            }
        }

        /// Assert the server closes the SSE stream without another data event.
        async fn expect_closed_no_event(&mut self) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            // Any buffered bytes must not contain another data frame payload.
            assert!(
                !self.buffer.lines().any(|line| line.starts_with("data:")),
                "unexpected buffered SSE event before close: {:?}",
                self.buffer
            );
            loop {
                let frame = tokio::time::timeout_at(deadline, self.body.frame())
                    .await
                    .expect("timed out waiting for SSE stream close");
                match frame {
                    None => return,
                    Some(Err(err)) => panic!("SSE body frame error: {err}"),
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            let text = String::from_utf8_lossy(data);
                            assert!(
                                !text.lines().any(|line| line.starts_with("data:")),
                                "unexpected SSE event after reset close: {text}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn session_sse_lag_beyond_ring_buffer_emits_reset_frame_and_closes_stream() {
        let dir = TempDir::new("api-sse-lag-reset");
        let state = state_with(
            &dir,
            Arc::new(ScriptedProvider::new(vec![])),
        );
        let id = "sse-lag-reset-sess";
        let mut custom_slot = crate::web::SessionSlot::new();
        custom_slot.events = Arc::new(crate::web::SessionEvents::new(4));
        let slot = Arc::new(custom_slot);
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.to_string(), Arc::clone(&slot));
        // Start the watcher and wait for its initial tasks snapshot so event ordering is
        // deterministic (no tasks frame interleaved with our probe flood).
        let slot = state.slot(id);
        let ready = wait_until(|| slot.events.last_seq() >= 1, Duration::from_secs(2)).await;
        assert!(ready, "task watcher did not publish initial snapshot");
        let baseline_seq = slot.events.last_seq();

        let app = crate::web::router(Arc::clone(&state));
        let mut reader = TestSseReader::open(&app, &format!("/api/sessions/{id}/events?since=0")).await;
        // Initial hello + replayed tasks snapshot.
        let (_, hello0) = reader.next_event().await;
        assert_eq!(hello0["type"], "hello", "{hello0}");
        assert!(hello0.get("reset").is_none(), "contiguous since=0 is not a reset: {hello0}");
        let (_, snapshot) = reader.next_event().await;
        assert_eq!(snapshot["type"], "tasks", "{snapshot}");

        // Publish 20 probes in one synchronous burst: the 4-slot broadcast/ring buffers
        // overflow and the forwarder sees Lagged with events evicted from the ring buffer.
        for n in 1..=20u64 {
            slot.events.publish(json!({"type": "probe", "n": n}));
        }

        // The forwarder must surface the unrecoverable gap as a mid-stream reset hello and
        // then close the stream — never deliver the non-contiguous suffix.
        let reset = loop {
            let (_, data) = reader.next_event().await;
            match data["type"].as_str() {
                Some("hello") if data["reset"] == true => break data,
                Some("probe") => panic!("non-contiguous suffix must not be delivered: {data}"),
                _ => {}
            }
        };
        assert_eq!(reset["last_seq"], baseline_seq + 20);
        assert!(reset["skipped"].as_u64().is_some_and(|skipped| skipped >= 1), "{reset}");
        reader.expect_closed_no_event().await;

        // A client that reconciles via GET /api/sessions/{id} reconnects from `last_seq`:
        // the new stream gets a non-reset hello and receives subsequent live events.
        let reconnect_since = reset["last_seq"].as_u64().unwrap();
        let mut reader2 = TestSseReader::open(
            &app,
            &format!("/api/sessions/{id}/events?since={reconnect_since}"),
        )
        .await;
        let (_, hello) = reader2.next_event().await;
        assert_eq!(hello["type"], "hello", "{hello}");
        assert!(hello.get("reset").is_none(), "resuming at last_seq is contiguous: {hello}");
        assert_eq!(hello["last_seq"], reconnect_since);
        let live_seq = slot.events.publish(json!({"type": "probe", "n": 21}));
        let (frame_id, live) = reader2.next_event().await;
        assert_eq!(live["type"], "probe", "{live}");
        assert_eq!(live["n"], 21);
        assert_eq!(live["seq"], live_seq);
        let expected_id = live_seq.to_string();
        assert_eq!(frame_id.as_deref(), Some(expected_id.as_str()));
    }

    #[tokio::test]
    async fn session_sse_initial_replay_gap_sends_reset_and_closes_stream() {
        let dir = TempDir::new("api-sse-initial-gap");
        let state = state_with(
            &dir,
            Arc::new(ScriptedProvider::new(vec![])),
        );
        let id = "sse-initial-gap-sess";
        let mut custom_slot = crate::web::SessionSlot::new();
        custom_slot.events = Arc::new(crate::web::SessionEvents::new(3));
        let slot = Arc::new(custom_slot);
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.to_string(), Arc::clone(&slot));
        let slot = state.slot(id);
        let ready = wait_until(|| slot.events.last_seq() >= 1, Duration::from_secs(2)).await;
        assert!(ready, "task watcher did not publish initial snapshot");
        // Flood past the 3-event ring so `since=0` cannot be replayed contiguously.
        for n in 1..=10u64 {
            slot.events.publish(json!({"type": "probe", "n": n}));
        }
        let last_seq = slot.events.last_seq();
        let app = crate::web::router(Arc::clone(&state));
        let mut reader = TestSseReader::open(&app, &format!("/api/sessions/{id}/events?since=0")).await;
        let (_, hello) = reader.next_event().await;
        assert_eq!(hello["type"], "hello", "{hello}");
        assert_eq!(hello["reset"], true, "initial replay gap flags reset: {hello}");
        assert_eq!(hello["last_seq"], last_seq);
        // No replayed suffix follows; the stream closes right after the reset hello.
        reader.expect_closed_no_event().await;
    }

    #[tokio::test]
    async fn tombstoned_slot_returns_404_for_detail_and_abort_but_abort_cancels_running() {
        let dir = TempDir::new("api-tombstone-detail");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])));
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "tomb-detail-sess", None);
        // Files exist; a deleted tombstone slot must still answer 404.
        let tombstone = Arc::new(crate::web::SessionSlot::new());
        tombstone.deleted.store(true, Ordering::SeqCst);
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.clone(), Arc::clone(&tombstone));

        let (status, body) = send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let abort_req = Request::builder()
            .method("POST")
            .uri(format!("/api/sessions/{id}/abort"))
            .body(Body::empty())
            .unwrap();
        let (status, body) = send_json(&app, abort_req).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);

        // A running non-deleted slot is still cancelled and reports was_running=true.
        let running_id = "abort-running-sess";
        let running_slot = Arc::new(crate::web::SessionSlot::new());
        running_slot.running.store(true, Ordering::SeqCst);
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(running_id.to_string(), Arc::clone(&running_slot));
        let abort_req = Request::builder()
            .method("POST")
            .uri(format!("/api/sessions/{running_id}/abort"))
            .body(Body::empty())
            .unwrap();
        let (status, body) = send_json(&app, abort_req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"ok": true, "was_running": true}));
        assert!(running_slot.cancel.load(Ordering::SeqCst));

        // Unknown/idle session keeps the compatibility 200 {"ok":true,"was_running":false}.
        let idle_req = Request::builder()
            .method("POST")
            .uri("/api/sessions/unknown-idle-sess/abort")
            .body(Body::empty())
            .unwrap();
        let (status, body) = send_json(&app, idle_req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"ok": true, "was_running": false}));
    }

    #[tokio::test]
    async fn session_stop_task_terminal_and_tombstoned_slot_behavior() {
        use crate::tasks::{TaskState, TaskStatus};
        let dir = TempDir::new("api-stop-task");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])));
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "stop-task-sess", None);
        let slot = state.slot(&id);

        let mut done = TaskState::new_agent(
            "a-done",
            "done",
            "explore",
            "test-model",
            std::path::PathBuf::from("/tmp/agents/a-done.jsonl"),
        );
        done.status = TaskStatus::Running;
        slot.tasks.register(done);
        slot.tasks.complete("a-done", "ok").unwrap();
        let mut running = TaskState::new_agent(
            "a-running",
            "running",
            "explore",
            "test-model",
            std::path::PathBuf::from("/tmp/agents/a-running.jsonl"),
        );
        running.status = TaskStatus::Running;
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        running.cancel_flag = Some(Arc::clone(&flag));
        slot.tasks.register(running);

        let post_empty = |uri: String| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .body(Body::empty())
                .unwrap()
        };

        // Terminal task -> 200 was_running:false, status stays completed.
        let (status, body) = send_json(
            &app,
            post_empty(format!("/api/sessions/{id}/tasks/a-done/stop")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"ok": true, "was_running": false}));
        assert_eq!(slot.tasks.get("a-done").unwrap().status, TaskStatus::Completed);

        // Running task -> killed, cancel flag set, was_running:true.
        let (status, body) = send_json(
            &app,
            post_empty(format!("/api/sessions/{id}/tasks/a-running/stop")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"ok": true, "was_running": true}));
        assert!(flag.load(Ordering::SeqCst));
        assert_eq!(slot.tasks.get("a-running").unwrap().status, TaskStatus::Killed);

        // Unknown task -> 404.
        let (status, _) = send_json(
            &app,
            post_empty(format!("/api/sessions/{id}/tasks/missing-task/stop")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Tombstoned (deleting) slot -> 404 even when the task is still in the registry.
        let mut live = TaskState::new_agent(
            "a-tomb",
            "tomb",
            "explore",
            "test-model",
            std::path::PathBuf::from("/tmp/agents/a-tomb.jsonl"),
        );
        live.status = TaskStatus::Running;
        slot.tasks.register(live);
        slot.deleted.store(true, Ordering::SeqCst);
        let (status, _) = send_json(
            &app,
            post_empty(format!("/api/sessions/{id}/tasks/a-tomb/stop")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(slot.tasks.get("a-tomb").unwrap().status, TaskStatus::Running);
    }

    #[tokio::test]
    async fn queued_messages_keep_inbox_and_client_id_order() {
        let dir = TempDir::new("api-queue-order");
        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("first reply"),
            end_turn_reply("continued reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "queue-order-sess", None);

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "initial question", "client_id": "c-init"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("initial run never reached provider");

        // Queue three messages with distinct client ids while the first run is active.
        for n in 1..=3 {
            let (status, body) = send_json(
                &app,
                post_json_request(
                    &format!("/api/sessions/{id}/messages"),
                    json!({"content": format!("queued message {n}"), "client_id": format!("c-{n}")}),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["accepted"], "queued", "{body}");
        }
        let slot = state.slot(&id);
        {
            // Metadata and inbox have the same order while still queued.
            let inbox = slot.inbox.lock().await.clone();
            let meta = slot
                .queued_meta
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            assert_eq!(inbox.len(), 3);
            assert_eq!(meta.len(), 3);
            for (index, (text, item)) in inbox.iter().zip(meta.iter()).enumerate() {
                assert_eq!(text, &format!("queued message {}", index + 1));
                assert_eq!(item.content, *text);
                let expected_client_id = format!("c-{}", index + 1);
                assert_eq!(item.client_id.as_deref(), Some(expected_client_id.as_str()));
            }
        }
        provider.release.notify_one();
        let log = wait_for_done_count(&state, &id, 2).await;

        let user_messages: Vec<&Value> = log
            .iter()
            .filter(|event| event["type"] == "user_message")
            .collect();
        let ids: Vec<&str> = user_messages
            .iter()
            .filter_map(|event| event["client_id"].as_str())
            .collect();
        assert_eq!(ids, vec!["c-1", "c-2", "c-3"], "{user_messages:?}");
        let texts: Vec<&str> = user_messages
            .iter()
            .filter_map(|event| event["text"].as_str())
            .collect();
        assert_eq!(texts, vec!["queued message 1", "queued message 2", "queued message 3"]);
        assert!(
            slot.queued_meta
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "every queued correlation entry must be consumed exactly once"
        );
        let second = provider.inner.seen()[1].messages.to_string();
        assert!(
            second.find("queued message 1").unwrap() < second.find("queued message 3").unwrap(),
            "continuation request must preserve queued order: {second}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_slow_slash_expansion_does_not_hold_coord_lock() {
        let dir = TempDir::new("api-slow-slash-idle");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("slow reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider);
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "slow-slash-idle", None);
        let marker = dir.path().join("slow-slash-idle.marker");
        write_slow_slash_skill(&dir, &marker);

        let app_post = app.clone();
        let id_post = id.clone();
        let post_task = tokio::spawn(async move {
            send_json(
                &app_post,
                post_json_request(
                    &format!("/api/sessions/{id_post}/messages"),
                    json!({"content": "/slowcmd"}),
                ),
            )
            .await
        });
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // While the embedded shell expansion is still running, `coord` must be free for
        // supervisor transitions and GET /api/sessions/{id} (`has_pending`).
        let slot = state.slot(&id);
        assert!(
            slot.coord.try_lock().is_ok(),
            "coord lock must not be held across slow slash expansion"
        );
        let (status, body) = post_task.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started", "{body}");
        wait_for_done_count(&state, &id, 1).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn active_queue_slow_slash_expansion_does_not_hold_coord_lock() {
        let dir = TempDir::new("api-slow-slash-active");
        let provider = Arc::new(BlockingProvider::new(vec![
            end_turn_reply("first reply"),
            end_turn_reply("queued reply"),
            end_turn_reply("unused title reply"),
        ]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = write_session_meta(&state, "slow-slash-active", None);
        let marker = dir.path().join("slow-slash-active.marker");
        write_slow_slash_skill(&dir, &marker);

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "long initial task"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("initial run never reached provider");

        let app_post = app.clone();
        let id_post = id.clone();
        let queued_task = tokio::spawn(async move {
            send_json(
                &app_post,
                post_json_request(
                    &format!("/api/sessions/{id_post}/messages"),
                    json!({"content": "/slowcmd"}),
                ),
            )
            .await
        });
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let slot = state.slot(&id);
        assert!(
            slot.coord.try_lock().is_ok(),
            "coord lock must not be held across slow slash expansion while a run is active"
        );
        // Keep the initial run blocked until the expansion finishes and the message is
        // queued, so this deterministically exercises the active/queue branch.
        let (status, body) = queued_task.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "queued", "{body}");
        provider.release.notify_one();
        wait_for_done_count(&state, &id, 2).await;
    }

    // ---------- permission approval loop (P1-1) ----------

    /// Non-read-only tool that records calls, used to trigger `Ask` in `default` mode.
    struct GatedTool {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::tools::contract::Tool for GatedTool {
        fn name(&self) -> &str {
            "gated"
        }

        fn description(&self) -> &str {
            "gated test tool"
        }

        fn input_schema(&self) -> Value {
            json!({"type": "object", "properties": {"cmd": {"type": "string"}}})
        }

        async fn call(
            &self,
            input: Value,
            _ctx: &crate::tools::contract::ToolContext,
        ) -> Result<crate::tools::contract::ToolResult, crate::tools::contract::ToolError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(crate::tools::contract::ToolResult::ok(format!(
                "gated-ok:{}",
                input["cmd"].as_str().unwrap_or("")
            )))
        }

        fn is_read_only(&self, _input: &Value) -> bool {
            false
        }

        fn permission_subject(&self, input: &Value) -> Option<String> {
            input.get("cmd").and_then(Value::as_str).map(str::to_string)
        }
    }

    fn permission_state(
        dir: &TempDir,
        provider: Arc<dyn LlmProvider>,
        calls: Arc<AtomicUsize>,
        timeout: Option<Duration>,
    ) -> Arc<WebState> {
        let mut cfg = test_config(dir);
        cfg.permission_mode = crate::permissions::PermissionMode::Default;
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(GatedTool { calls }));
        let state = WebState::new(
            cfg,
            provider,
            Arc::new(registry),
            Arc::new(McpManager::empty()),
            None,
        );
        let state = match timeout {
            Some(timeout) => state.with_approval_timeout(timeout),
            None => state,
        };
        Arc::new(state)
    }

    /// Existing session meta with `custom_title = true` so background auto-title never
    /// consumes scripted provider replies during permission tests.
    fn fixed_title_session(state: &WebState, id: &str) -> String {
        let id = write_session_meta(state, id, None);
        let mut meta = session_meta::load(&state.session_dir, &id).unwrap();
        meta.custom_title = true;
        meta.title = "固定标题".to_string();
        session_meta::save(&state.session_dir, &meta).unwrap();
        id
    }

    async fn wait_until_permission_event(state: &Arc<WebState>, id: &str) -> Value {
        for _ in 0..500 {
            if let Some(event) = state
                .slot(id)
                .events
                .replay_since(0)
                .into_iter()
                .find(|event| event["type"] == "permission_request")
            {
                return event;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for permission_request: {:?}",
            state.slot(id).events.replay_since(0)
        );
    }

    #[tokio::test]
    async fn permission_request_publishes_sse_and_resolves_via_http() {
        let dir = TempDir::new("api-permission-allow");
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("t1", "gated", json!({"cmd": "echo hi"}))]),
            end_turn_reply("tool finished"),
        ]));
        let state = permission_state(&dir, provider, Arc::clone(&calls), None);
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "perm-allow");

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "run gated"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started", "{body}");

        let event = wait_until_permission_event(&state, &id).await;
        assert_eq!(event["session_id"], id.as_str());
        assert_eq!(event["tool_name"], "gated");
        assert_eq!(event["reason"], "`gated` requires permission");
        assert_eq!(event["summary"], "{\"cmd\":\"echo hi\"}");
        assert_eq!(event["seq"].as_u64().is_some(), true);
        let request_id = event["request_id"].as_str().unwrap().to_string();
        assert_eq!(calls.load(Ordering::SeqCst), 0, "tool must wait for approval");

        // Invalid decision / empty request_id -> 400.
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "maybe"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": "", "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Unknown request id -> 404; request id of another session -> 404.
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": "does-not-exist", "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let other_id = fixed_title_session(&state, "perm-allow-other");
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{other_id}/permission"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["decision"], "allow");
        assert_eq!(body["tool_name"], "gated");

        let log = wait_for_done_count(&state, &id, 1).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            log.iter().any(|event| event["type"] == "permission_resolved"
                && event["request_id"] == request_id.as_str()
                && event["decision"] == "allow"),
            "{log:?}"
        );
        assert!(
            log.iter().any(|event| event["type"] == "tool_result"
                && event["is_error"] != true
                && event["content"].as_str().is_some_and(|c| c.contains("gated-ok:echo hi"))),
            "{log:?}"
        );

        // Resolving the same request again -> 409.
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn permission_allow_session_skips_prompt_for_same_tool_and_subject() {
        let dir = TempDir::new("api-permission-session");
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("t1", "gated", json!({"cmd": "echo hi"}))]),
            end_turn_reply("first finished"),
            tool_use_reply(&[("t2", "gated", json!({"cmd": "echo hi"}))]),
            end_turn_reply("second finished"),
        ]));
        let state = permission_state(&dir, provider, Arc::clone(&calls), None);
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "perm-session");

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "first"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let event = wait_until_permission_event(&state, &id).await;
        let request_id = event["request_id"].as_str().unwrap().to_string();
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "allow_session"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["decision"], "allow_session");
        wait_for_done_count(&state, &id, 1).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Second turn with the same tool + subject: session allow skips the prompt entirely.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "second"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let log = wait_for_done_count(&state, &id, 2).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            log.iter().filter(|event| event["type"] == "permission_request").count(),
            1,
            "session allow must not prompt again for the same tool + subject: {log:?}"
        );
        assert!(
            log.iter()
                .filter(|event| event["type"] == "tool_result")
                .all(|event| event["is_error"] != true),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn permission_timeout_denies_tool_and_expired_resolution_returns_409() {
        let dir = TempDir::new("api-permission-timeout");
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("t1", "gated", json!({"cmd": "echo slow"}))]),
            end_turn_reply("after denial"),
        ]));
        let state = permission_state(
            &dir,
            provider,
            Arc::clone(&calls),
            Some(Duration::from_millis(120)),
        );
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "perm-timeout");

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "run"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let event = wait_until_permission_event(&state, &id).await;
        let request_id = event["request_id"].as_str().unwrap().to_string();

        let log = wait_for_done_count(&state, &id, 1).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "timed-out approval must not run the tool");
        assert!(
            log.iter().any(|event| event["type"] == "permission_resolved"
                && event["request_id"] == request_id.as_str()
                && event["decision"] == "timeout"),
            "{log:?}"
        );
        assert!(
            log.iter().any(|event| event["type"] == "tool_result"
                && event["is_error"] == true
                && event["content"].as_str().is_some_and(|c| c.contains("timed out"))),
            "{log:?}"
        );
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn abort_cancels_pending_permission_request() {
        let dir = TempDir::new("api-permission-abort");
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(ScriptedProvider::new(vec![
            tool_use_reply(&[("t1", "gated", json!({"cmd": "echo wait"}))]),
            end_turn_reply("must not be reached"),
        ]));
        let state = permission_state(&dir, provider, Arc::clone(&calls), None);
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "perm-abort");

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "run"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let event = wait_until_permission_event(&state, &id).await;
        let request_id = event["request_id"].as_str().unwrap().to_string();

        let (status, body) = send_json(
            &app,
            post_json_request(&format!("/api/sessions/{id}/abort"), json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["was_running"], true, "{body}");
        let log = wait_for_done_count(&state, &id, 1).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            log.iter().any(|event| event["type"] == "permission_resolved"
                && event["request_id"] == request_id.as_str()
                && event["decision"] == "cancelled"),
            "{log:?}"
        );
        assert!(
            log.iter().any(|event| event["type"] == "done" && event["cancelled"] == true),
            "{log:?}"
        );
        // Late resolution of the cancelled request -> 409.
        let (status, _) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }

    // -----------------------------------------------------------------------
    // BUG-42: session model override persisted in SessionMeta
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn session_model_override_is_persisted_and_restored_for_compact_threshold() {
        let dir = TempDir::new("api-session-model-meta");
        let mut config = test_config(&dir);
        config.model_limits.insert(
            "test-model".into(),
            crate::config::ModelLimits { context_window: 1_000_000, max_output_tokens: Some(384_000) },
        );
        config.model_limits.insert(
            "big-model".into(),
            crate::config::ModelLimits { context_window: 2_000_000, max_output_tokens: Some(384_000) },
        );
        let default_provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("default-1"),
            end_turn_reply("default-2"),
            end_turn_reply("default-3"),
        ]));
        let big_provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("big-1"),
            end_turn_reply("big-2"),
            end_turn_reply("big-3"),
        ]));
        let factory_models = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let models_for_factory = Arc::clone(&factory_models);
        let default_llm: Arc<dyn LlmProvider> = default_provider.clone();
        let big_llm: Arc<dyn LlmProvider> = big_provider.clone();
        let factory: LlmFactory = Arc::new(move |model: &str| {
            models_for_factory.lock().unwrap().push(model.to_string());
            if model == "big-model" {
                Ok(Arc::clone(&big_llm))
            } else {
                Ok(Arc::clone(&default_llm))
            }
        });
        let state = Arc::new(
            WebState::new(
                config,
                default_provider.clone(),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_llm_factory(factory),
        );
        let expected_default = crate::context::resolved_auto_compact_threshold(
            "test-model",
            &crate::context::CompactSettings::from_config(&state.config_snapshot()),
            &state.effective_model_limits_for(&state.config_snapshot()),
        );
        let expected_big = crate::context::resolved_auto_compact_threshold(
            "big-model",
            &crate::context::CompactSettings::from_config(&state.config_snapshot()),
            &state.effective_model_limits_for(&state.config_snapshot()),
        );
        assert_ne!(expected_default, expected_big);
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "model-meta-sess");

        // First turn switches the session to big-model: override lands in SessionMeta.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "use big", "model": "big-model"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let log = wait_for_done_count(&state, &id, 1).await;
        let done = log.iter().rev().find(|event| event["type"] == "done").unwrap();
        assert_eq!(done["ok"], true, "{done}");
        assert_eq!(
            session_meta::load(&state.session_dir, &id).unwrap().model.as_deref(),
            Some("big-model")
        );
        let (status, detail) = send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["compact_threshold"], expected_big, "{detail}");
        assert_eq!(big_provider.seen().len(), 1);

        // Drop the runtime slot (simulates refresh/restart): GET detail must still resolve
        // compact_threshold against the persisted session model, not the global model.
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);
        let (status, detail) = send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(
            detail["compact_threshold"], expected_big,
            "persisted session model must drive compact_threshold after slot loss: {detail}"
        );

        // The next run without an explicit model rebuilds the context with big-model.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "keep big"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let log = wait_for_done_count(&state, &id, 1).await;
        assert_eq!(
            log.iter().rev().find(|event| event["type"] == "done").unwrap()["ok"],
            true
        );
        {
            let slot = state.slot(&id);
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().expect("context stored after run");
            assert_eq!(ctx.model, "big-model", "persisted override restored into rebuilt context");
        }
        assert_eq!(big_provider.seen().len(), 2);

        // Switching back to the configured default clears the persisted override.
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "back to default", "model": "test-model"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let log = wait_for_done_count(&state, &id, 2).await;
        assert_eq!(
            log.iter().rev().find(|event| event["type"] == "done").unwrap()["ok"],
            true
        );
        assert!(
            session_meta::load(&state.session_dir, &id).unwrap().model.is_none(),
            "switching to the configured default clears the stored override"
        );
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);
        let (status, detail) = send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["compact_threshold"], expected_default, "{detail}");
    }

    // -----------------------------------------------------------------------
    // BUG-20: lightweight session topology endpoint
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn session_topology_endpoint_returns_persisted_graph_with_validation() {
        let dir = TempDir::new("api-session-topology");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(Vec::new())));
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "topo-only-sess");

        // Missing topology -> 200 {"topology": null}, without creating a runtime slot.
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/sessions/{id}/topology")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"topology": null}));
        assert!(
            !state
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains_key(&id),
            "GET topology must not create a slot"
        );

        // Persisted topology -> same shape as GET /api/sessions/{id}'s `topology` field.
        let topology: crate::topology::SessionTopology = serde_json::from_value(json!({
            "title": "lab",
            "nodes": [{"id": "host:1", "label": "Host 1"}],
            "edges": [],
            "updated_at_ms": 1234
        }))
        .unwrap();
        crate::topology::save_topology(&state.session_dir, &id, &topology).unwrap();
        let (status, topo) = send_json(
            &app,
            get_request(&format!("/api/sessions/{id}/topology")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{topo}");
        assert_eq!(topo["topology"]["title"], "lab");
        assert_eq!(topo["topology"]["nodes"][0]["id"], "host:1");
        let (status, detail) = send_json(&app, get_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["topology"], topo["topology"]);

        // Invalid id -> 400; unknown session -> 404.
        let (status, err) = send_json(
            &app,
            get_request("/api/sessions/bad%20id/topology"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
        let (status, err) = send_json(
            &app,
            get_request("/api/sessions/no-such-session/topology"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{err}");
        assert_eq!(err, json!({"error": "session not found"}));

        // Deleted sessions answer 404.
        let (status, body) = send_json(&app, delete_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, err) = send_json(
            &app,
            get_request(&format!("/api/sessions/{id}/topology")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{err}");
    }

    // -----------------------------------------------------------------------
    // BUG-53: deleting a session removes its persisted tool results
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn delete_session_removes_persisted_tool_results_for_that_session_only() {
        let dir = TempDir::new("api-delete-tool-results");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(Vec::new())));
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "tool-results-del");
        let other_id = fixed_title_session(&state, "tool-results-keep");

        let results_dir = session::session_tool_results_dir(&state.session_dir, &id).unwrap();
        let other_dir = session::session_tool_results_dir(&state.session_dir, &other_id).unwrap();
        std::fs::create_dir_all(&results_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        std::fs::write(results_dir.join("big-output.txt"), b"sensitive body").unwrap();
        std::fs::write(other_dir.join("keep.txt"), b"other session").unwrap();

        let (status, body) = send_json(&app, delete_request(&format!("/api/sessions/{id}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!results_dir.exists(), "deleted session tool results must be removed");
        assert!(other_dir.join("keep.txt").is_file(), "other sessions' tool results stay");
    }

    /// State whose subagent transcript dir lives under the temp dir (never the real home).
    fn state_with_transcripts(
        dir: &TempDir,
        transcripts: &std::path::Path,
    ) -> (Arc<WebState>, crate::web::Router) {
        let state = Arc::new(
            WebState::new(
                test_config(dir),
                Arc::new(ScriptedProvider::new(Vec::new())),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_transcript_dir(transcripts),
        );
        let app = crate::web::router(Arc::clone(&state));
        (state, app)
    }

    fn write_agent_transcript(
        transcripts: &std::path::Path,
        agent_id: &str,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) {
        std::fs::create_dir_all(transcripts).unwrap();
        std::fs::write(
            transcripts.join(format!("{agent_id}.jsonl")),
            "{\"role\":\"user\",\"content\":\"secret tool output\"}\n",
        )
        .unwrap();
        let meta = json!({
            "agent_id": agent_id,
            "agent_type": "explore",
            "session_id": session_id,
            "project_id": project_id,
        });
        std::fs::write(
            transcripts.join(format!("{agent_id}.json")),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn agent_transcript_requires_and_enforces_session_or_project_ownership() {
        let dir = TempDir::new("api-agent-transcript-owner");
        let transcripts = dir.path().join("agents");
        let (state, app) = state_with_transcripts(&dir, &transcripts);
        let mine = fixed_title_session(&state, "owner-mine");
        let theirs = fixed_title_session(&state, "owner-theirs");
        let project = state.projects.default_project_id().expect("default project");

        write_agent_transcript(&transcripts, "a-owned-mine", Some(&mine), Some(&project));
        write_agent_transcript(&transcripts, "a-owned-theirs", Some(&theirs), Some(&project));
        write_agent_transcript(&transcripts, "a-project-only", None, Some(&project));
        write_agent_transcript(&transcripts, "a-legacy", None, None);
        std::fs::write(
            transcripts.join("a-no-meta.jsonl"),
            "{\"role\":\"user\",\"content\":\"hi\"}\n",
        )
        .unwrap();

        // No ownership parameter → 400 (never serves anything without a claimed owner).
        let (status, body) = send_json(&app, get_request("/api/agents/a-owned-mine/transcript")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "session_id or project_id is required");
        // Blank parameters count as missing.
        let (status, _) =
            send_json(&app, get_request("/api/agents/a-owned-mine/transcript?session_id=%20&project_id=")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Owning session reads its transcript.
        let (status, body) =
            send_json(&app, get_request(&format!("/api/agents/a-owned-mine/transcript?session_id={mine}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["meta"]["session_id"], mine.as_str());
        assert_eq!(body["messages"][0]["content"], "secret tool output");

        // Another session of the same project is refused (indistinguishable from missing).
        let (status, body) =
            send_json(&app, get_request(&format!("/api/agents/a-owned-mine/transcript?session_id={theirs}"))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "transcript not found");
        // ... even when it also names the right project: a session-owned transcript is bound
        // to its session, not readable by every session of the project.
        let (status, _) = send_json(
            &app,
            get_request(&format!("/api/agents/a-owned-mine/transcript?session_id={theirs}&project_id={project}")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Project alone does not expose session-owned transcripts.
        let (status, _) = send_json(
            &app,
            get_request(&format!("/api/agents/a-owned-mine/transcript?project_id={project}")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Project-only transcript: readable with the project, not with an unrelated project
        // or a non-existing project.
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-project-only/transcript?project_id={project}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _) = send_json(
            &app,
            get_request("/api/agents/a-project-only/transcript?project_id=no-such-project"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Unknown session id is refused before any lookup.
        let (status, _) = send_json(
            &app,
            get_request("/api/agents/a-owned-mine/transcript?session_id=no-such-session"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Legacy records without ownership are attributed to the default project: readable
        // with the default project id (alone or together with a session), never with another
        // project, never by a session id alone.
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-legacy/transcript?project_id={project}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["id"], "a-legacy");
        assert_eq!(body["messages"][0]["content"], "secret tool output");
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-legacy/transcript?session_id={mine}&project_id={project}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // A session of the default project, naming a *different* (existing) project → 404.
        let other = create_project_in(&state, "legacy-other");
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-legacy/transcript?project_id={other}")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "transcript not found");
        // Session alone (no project claim) does not reach a legacy record.
        let (status, _) = send_json(
            &app,
            get_request(&format!("/api/agents/a-legacy/transcript?session_id={mine}")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Transcript without any metadata file is pre-ownership data too: readable with the
        // default project (served with `meta: null`), never by a session id alone.
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-no-meta/transcript?project_id={project}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["meta"].is_null(), "{body}");
        assert_eq!(body["messages"][0]["content"], "hi");
        let (status, _) = send_json(
            &app,
            get_request(&format!("/api/agents/a-no-meta/transcript?session_id={mine}")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A metadata-less (legacy / still-running background) transcript is readable by the
    /// session whose own persisted `agent` tool result names its exact agentId. References
    /// from other tools, indented report lines or plain user text must never grant access, and
    /// explicit owner metadata is never overridden.
    #[tokio::test]
    async fn legacy_transcript_ownership_falls_back_to_session_launch_record_only() {
        let dir = TempDir::new("api-agent-transcript-legacy-proof");
        let transcripts = dir.path().join("agents");
        let (state, app) = state_with_transcripts(&dir, &transcripts);
        let other_project = create_project_in(&state, "legacy-proof-project");
        let sid = "legacy-proof-sess";
        let meta = session_meta::SessionMeta::fresh(
            sid,
            "legacy proof session",
            state.cwd.to_string_lossy().into_owned(),
        )
        .with_project_id(Some(other_project.clone()));
        session_meta::save(&state.session_dir, &meta).unwrap();
        let transcript = [
            // Real launch record: paired `agent` tool_use + tool_result with column-zero trailer.
            r#"{"role":"assistant","content":[{"type":"tool_use","id":"tu-agent-1","name":"agent","input":{"description":"sync","prompt":"go"}}]}"#,
            r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-agent-1","content":"[Subagent report] wrapped\n  report body\n\nagentId: a-legacy-proof\n<usage>turns: 1, input_tokens: 2, output_tokens: 3, duration_ms: 4</usage>"}]}"#,
            // Another launch whose transcript explicitly records a different session owner.
            r#"{"role":"assistant","content":[{"type":"tool_use","id":"tu-agent-2","name":"agent","input":{"description":"owned","prompt":"go"}}]}"#,
            r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-agent-2","content":"report\n\nagentId: a-owned-elsewhere"}]}"#,
            // A running background agent has only its live JSONL (metadata is written at finalize).
            r#"{"role":"assistant","content":[{"type":"tool_use","id":"tu-agent-4","name":"agent","input":{"description":"bg","prompt":"go"}}]}"#,
            r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-agent-4","content":"Async agent launched successfully.\nagentId: a-no-meta-proof\noutput_file: /tmp/x.jsonl"}]}"#,
            // A microcompacted old result from the new backend keeps its identity trailer.
            r#"{"role":"assistant","content":[{"type":"tool_use","id":"tu-agent-5","name":"agent","input":{"description":"old sync","prompt":"go"}}]}"#,
            r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-agent-5","content":"[Old tool result content cleared]\n\nagentId: a-cleared-proof\n<usage>turns: 1, input_tokens: 2, output_tokens: 3, duration_ms: 4</usage>"}]}"#,
            // Forged references: non-agent tool result, indented report line, plain user text.
            r#"{"role":"assistant","content":[{"type":"tool_use","id":"tu-bash-1","name":"bash","input":{}}]}"#,
            r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-bash-1","content":"agentId: a-forged-bash"}]}"#,
            r#"{"role":"assistant","content":[{"type":"tool_use","id":"tu-agent-3","name":"agent","input":{"description":"x","prompt":"y"}}]}"#,
            r#"{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu-agent-3","content":"[Subagent report] wrapped\n  agentId: a-forged-indented\n  body\n\nagentId: a-real-second"}]}"#,
            r#"{"role":"user","content":"agentId: a-forged-user-text"}"#,
        ]
        .join("\n");
        std::fs::write(session::transcript_path(&state.session_dir, sid).unwrap(), transcript).unwrap();

        let legacy = "a-legacy-proof";
        let no_meta = "a-no-meta-proof";
        let cleared = "a-cleared-proof";
        let owned_elsewhere = "a-owned-elsewhere";
        write_agent_transcript(&transcripts, legacy, None, None);
        std::fs::write(
            transcripts.join(no_meta.to_string() + ".jsonl"),
            "{\"role\":\"user\",\"content\":\"running child\"}\n",
        )
        .unwrap();
        std::fs::write(
            transcripts.join(cleared.to_string() + ".jsonl"),
            "{\"role\":\"user\",\"content\":\"cleared child\"}\n",
        )
        .unwrap();
        write_agent_transcript(&transcripts, owned_elsewhere, Some("some-other-session"), Some(&other_project));
        write_agent_transcript(&transcripts, "a-forged-bash", None, None);
        write_agent_transcript(&transcripts, "a-forged-indented", None, None);
        write_agent_transcript(&transcripts, "a-forged-user-text", None, None);

        // Legacy record in a non-default project: previously 404 with session_id alone or
        // session_id + project_id; now readable through the session's own launch record.
        let (status, body) = send_json(
            &app,
            get_request("/api/agents/a-legacy-proof/transcript?session_id=legacy-proof-sess"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["messages"][0]["content"], "secret tool output");
        let (status, body) = send_json(
            &app,
            get_request(
                "/api/agents/a-legacy-proof/transcript?session_id=legacy-proof-sess&project_id=",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "blank project_id counts as absent -> {body}");
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-legacy-proof/transcript?session_id=legacy-proof-sess&project_id={other_project}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["id"], legacy);
        // Missing metadata (for example a background transcript still running) is served too.
        let (status, body) = send_json(
            &app,
            get_request("/api/agents/a-no-meta-proof/transcript?session_id=legacy-proof-sess"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["meta"].is_null(), "{body}");
        assert_eq!(body["messages"][0]["content"], "running child");
        // A cleared-but-trailer-preserved agent result still proves ownership.
        let (status, body) = send_json(
            &app,
            get_request("/api/agents/a-cleared-proof/transcript?session_id=legacy-proof-sess"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["messages"][0]["content"], "cleared child");
        // A second session (empty history) cannot read the same legacy record.
        let empty_sid = "legacy-proof-empty";
        let empty_meta = session_meta::SessionMeta::fresh(
            empty_sid,
            "empty",
            state.cwd.to_string_lossy().into_owned(),
        )
        .with_project_id(Some(other_project.clone()));
        session_meta::save(&state.session_dir, &empty_meta).unwrap();
        let (status, _) = send_json(
            &app,
            get_request("/api/agents/a-legacy-proof/transcript?session_id=legacy-proof-empty"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Forged references never prove ownership.
        for id in ["a-forged-bash", "a-forged-indented", "a-forged-user-text"] {
            let (status, body) = send_json(
                &app,
                get_request(&format!("/api/agents/{id}/transcript?session_id=legacy-proof-sess")),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{id}: {body}");
        }
        // Explicit owner metadata is never overridden by a history reference.
        let (status, body) = send_json(
            &app,
            get_request(&format!("/api/agents/a-owned-elsewhere/transcript?session_id=legacy-proof-sess&project_id={other_project}")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    /// Create a project directly in the store (no HTTP) and return its id.
    fn create_project_in(state: &WebState, name: &str) -> String {
        let project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: name.to_string(),
                description: None,
                color: None,
                cwd: Some(state.startup_config.cwd.display().to_string()),
                scope: None,
            })
            .expect("project created");
        project.id
    }

    #[tokio::test]
    async fn delete_session_cascades_to_owned_transcripts_background_commands_and_usage() {
        let dir = TempDir::new("api-delete-derived");
        let transcripts = dir.path().join("agents");
        let (state, app) = state_with_transcripts(&dir, &transcripts);
        let mine = fixed_title_session(&state, "derived-mine");
        let sibling = fixed_title_session(&state, "derived-sibling");
        let project = state.projects.default_project_id().expect("default project");

        write_agent_transcript(&transcripts, "a-del-mine", Some(&mine), Some(&project));
        write_agent_transcript(&transcripts, "a-del-sibling", Some(&sibling), Some(&project));
        write_agent_transcript(&transcripts, "a-del-project", None, Some(&project));
        write_agent_transcript(&transcripts, "a-del-legacy", None, None);

        // Usage ledger entries for both sessions.
        let record = |session: &str, tokens: i64| {
            let meta = crate::usage::UsageMeta {
                store: Arc::clone(&state.usage),
                source: crate::usage::UsageSource::ChatMain,
                actor_id: None,
                project_id: Some(project.clone()),
                project_name: None,
                session_id: Some(session.to_string()),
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
            state.usage.record(&meta, "test-model", "test", &crate::core::events::UsageTotals {
                input_tokens: tokens,
                output_tokens: 1,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            });
        };
        record(&mine, 11);
        record(&sibling, 22);
        state.usage.flush();

        let (status, body) = send_json(&app, delete_request(&format!("/api/sessions/{mine}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Only this session's transcript is gone; sibling, project-only and legacy remain.
        assert!(!transcripts.join("a-del-mine.jsonl").exists());
        assert!(!transcripts.join("a-del-mine.json").exists());
        assert!(transcripts.join("a-del-sibling.jsonl").is_file());
        assert!(transcripts.join("a-del-project.jsonl").is_file());
        assert!(transcripts.join("a-del-legacy.jsonl").is_file());

        // Its usage records are gone; the sibling's survive.
        state.usage.flush();
        let remaining = state.usage.query_all(&crate::usage::UsageFilter::default());
        let sessions: Vec<_> = remaining.iter().filter_map(|r| r.session_id.clone()).collect();
        assert_eq!(sessions, vec![sibling.as_str()], "{remaining:?}");
        let on_disk = std::fs::read_to_string(state.usage.path()).unwrap();
        assert!(!on_disk.contains(&mine), "{on_disk}");
        assert!(on_disk.contains(&sibling), "{on_disk}");
    }

    #[tokio::test]
    async fn session_endpoints_enforce_optional_project_scope() {
        let dir = TempDir::new("api-session-project-scope");
        let _home = crate::config::test_support::IsolatedOxsyHome::new("api-session-scope").await;
        let transcripts = dir.path().join("agents");
        let state = Arc::new(
            WebState::new(
                test_config(&dir),
                Arc::new(ScriptedProvider::new(vec![
                    end_turn_reply("reply one"),
                    end_turn_reply("reply two"),
                    end_turn_reply("continued"),
                ])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_transcript_dir(&transcripts),
        );
        let proj_a = create_project_in(&state, "Scope A");
        let proj_b = create_project_in(&state, "Scope B");
        let app = crate::web::router(Arc::clone(&state));
        let sid = "scope-sess-1";
        let save_scoped_meta = |id: &str, title: &str| {
            let now = session_meta::now_unix_ms();
            let meta = session_meta::SessionMeta {
                id: id.to_string(),
                title: title.to_string(),
                custom_title: true,
                title_auto: true,
                title_user_messages: 1,
                cwd: dir.path().to_string_lossy().into_owned(),
                created_at_ms: now,
                updated_at_ms: now,
                forked_from: None,
                project_id: Some(proj_a.clone()),
                last_context_tokens: None,
                engagement_mode: crate::engagement::EngagementMode::RedTeam,
                scope: None,
                model: None,
                commander: false,
            };
            session_meta::save(&state.session_dir, &meta).unwrap();
        };
        use anthropic::types::messages::MessageParam;
        session::save_session(
            &state.session_dir,
            sid,
            &[MessageParam::user("hello"), MessageParam::assistant("world")],
        )
        .unwrap();
        save_scoped_meta(sid, "Scoped");
        // Interrupted session for `POST /continue`.
        let cont_sid = "scope-sess-cont";
        session::save_session(
            &state.session_dir,
            cont_sid,
            &[MessageParam::user("unanswered")],
        )
        .unwrap();
        save_scoped_meta(cont_sid, "Scoped Continue");
        // A running task and a pending approval owned by `sid`.
        let slot = state.slot(sid);
        let mut task = crate::tasks::TaskState::new_agent(
            "ag-scope-stop",
            "stop me",
            "explore",
            "test-model",
            dir.path().join("ag-scope.jsonl"),
        );
        task.status = crate::tasks::TaskStatus::Running;
        task.session_id = Some(sid.to_string());
        slot.tasks.register(task);
        let approval = state.approvals.register(
            sid,
            crate::permissions::PermissionRequest {
                tool_name: "bash".into(),
                reason: "test".into(),
                summary: "echo hi".into(),
                session_key: "bash:echo hi".into(),
                risk_request_id: None,
            },
        );
        let request_id = approval.request_id().to_string();
        write_agent_transcript(&transcripts, "a-scope", Some(sid), Some(&proj_a));

        // No project_id keeps the legacy behavior (200) on session endpoints.
        let (st, body) = send_json(&app, get_request(&format!("/api/sessions/{sid}"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        // Unknown project_id is a 400 on the scope param.
        let (st, body) = send_json(
            &app,
            get_request(&format!("/api/sessions/{sid}?project_id=no-such-project")),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

        let wrong = format!("project_id={proj_b}");
        let right = format!("project_id={proj_a}");

        // GET /api/sessions/{id}
        let (st, body) = send_json(&app, get_request(&format!("/api/sessions/{sid}?{wrong}"))).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(&app, get_request(&format!("/api/sessions/{sid}?{right}"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["project_id"], proj_a.as_str());

        // GET /api/sessions/{id}/topology, /tasks, /approvals, /blackboard
        for suffix in ["topology", "tasks", "approvals", "blackboard"] {
            let (st, body) = send_json(
                &app,
                get_request(&format!("/api/sessions/{sid}/{suffix}?{wrong}")),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{suffix} wrong: {body}");
            let (st, body) = send_json(
                &app,
                get_request(&format!("/api/sessions/{sid}/{suffix}?{right}")),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{suffix} right: {body}");
        }

        // GET /api/sessions/{id}/events (SSE)
        let (st, body) = send_json(
            &app,
            get_request(&format!("/api/sessions/{sid}/events?{wrong}")),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let res = app
            .clone()
            .oneshot(get_request(&format!("/api/sessions/{sid}/events?{right}")),
        )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        drop(res);

        // Attachments: upload, list, download
        let upload_uri = |project: &str| {
            format!(
                "/api/sessions/{sid}/attachments?filename=note.txt&project_id={project}"
            )
        };
        let upload_req = |project: &str| {
            Request::builder()
                .method("POST")
                .uri(upload_uri(project))
                .body(Body::from("hello attachment"))
                .unwrap()
        };
        let (st, body) = send_json(&app, upload_req(&proj_b)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(&app, upload_req(&proj_a)).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let file_id = body["id"].as_str().expect("attachment id").to_string();
        let (st, body) = send_json(
            &app,
            get_request(&format!("/api/sessions/{sid}/attachments?{wrong}")),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            get_request(&format!("/api/sessions/{sid}/attachments?{right}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let (st, _) = send(
            &app,
            get_request(&format!("/api/attachments/{sid}/{file_id}?{wrong}")),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, body) = send(
            &app,
            get_request(&format!("/api/attachments/{sid}/{file_id}?{right}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "hello attachment");

        // POST /rename, /fork, /continue, /abort
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/rename?{wrong}"),
                json!({"title": "nope"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/rename?{right}"),
                json!({"title": "Scoped Renamed"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(session_meta::load(&state.session_dir, sid).unwrap().title, "Scoped Renamed");

        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/fork?{wrong}"),
                json!({"message_index": 1}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/fork?{right}"),
                json!({"message_index": 1}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["project_id"], proj_a.as_str());

        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{cont_sid}/continue?{wrong}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert!(
            !state
                .slot(cont_sid)
                .events
                .replay_since(0)
                .iter()
                .any(|e| e["type"] == "run_start"),
            "rejected continue must not start a run"
        );
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{cont_sid}/continue?{right}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        wait_for_done_count(&state, cont_sid, 1).await;

        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/abort?{wrong}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/abort?{right}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");

        // POST /permission?project_id=...
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/permission?{wrong}"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(state.approvals.pending_requests(sid).len(), 1, "rejected request must not resolve");
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/permission?{right}"),
                json!({"request_id": request_id, "decision": "allow"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");

        // POST /api/sessions/{id}/tasks/{task_id}/stop?project_id=...
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/tasks/ag-scope-stop/stop?{wrong}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            slot.tasks.get("ag-scope-stop").unwrap().status,
            crate::tasks::TaskStatus::Running
        );
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/tasks/ag-scope-stop/stop?{right}"),
                json!({}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["was_running"], true);

        // POST /api/sessions/{id}/messages — query project_id and body project_id.
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/messages?{wrong}"),
                json!({"content": "blocked query"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/messages?{right}"),
                json!({"content": "allowed query"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        wait_for_done_count(&state, sid, 1).await;
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/messages"),
                json!({"content": "blocked body", "project_id": proj_b}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{sid}/messages"),
                json!({"content": "allowed body", "project_id": proj_a}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        wait_for_done_count(&state, sid, 2).await;

        // GET /api/agents/{agent_id}/transcript?session_id=&project_id=
        let (st, body) = send_json(
            &app,
            get_request(&format!(
                "/api/agents/a-scope/transcript?session_id={sid}&{wrong}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        let (st, body) = send_json(
            &app,
            get_request(&format!(
                "/api/agents/a-scope/transcript?session_id={sid}&{right}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["id"], "a-scope");

        // DELETE /api/sessions/{id}?project_id=...
        let (st, body) = send_json(
            &app,
            delete_request(&format!("/api/sessions/{sid}?{wrong}")),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert!(session::transcript_path(&state.session_dir, sid).unwrap().exists());
        let (st, body) = send_json(
            &app,
            delete_request(&format!("/api/sessions/{sid}?{right}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert!(!session::transcript_path(&state.session_dir, sid).unwrap().exists());
    }

    #[tokio::test]
    async fn session_list_and_search_reject_invalid_scope_identifiers() {
        let dir = TempDir::new("api-session-list-scope");
        let transcripts = dir.path().join("agents");
        let (state, app) = state_with_transcripts(&dir, &transcripts);
        let proj_a = create_project_in(&state, "List Scope A");
        let proj_b = create_project_in(&state, "List Scope B");
        let sid = write_session_meta(&state, "list-scope-sess", None);
        let mut meta = session_meta::load(&state.session_dir, &sid).unwrap();
        meta.project_id = Some(proj_a.clone());
        session_meta::save(&state.session_dir, &meta).unwrap();
        let other_sid = "list-scope-other";
        let mut other_meta = session_meta::SessionMeta::fresh(
            other_sid,
            "other project session",
            dir.path().to_string_lossy().into_owned(),
        );
        other_meta.project_id = Some(proj_b.clone());
        session_meta::save(&state.session_dir, &other_meta).unwrap();

        for uri in [
            "/api/sessions?project_id=../evil".to_string(),
            "/api/sessions?project_id=no-such-project".to_string(),
            "/api/sessions?session_id=bad%20id".to_string(),
            format!("/api/sessions?project_id={proj_a}&session_id={other_sid}"),
            "/api/sessions/search?q=hello&project_id=../evil".to_string(),
            "/api/sessions/search?q=hello&project_id=no-such-project".to_string(),
            "/api/sessions/search?q=hello&session_id=bad%20id".to_string(),
            format!(
                "/api/sessions/search?q=hello&project_id={proj_a}&session_id={other_sid}"
            ),
            "/api/sessions/search?project_id=no-such-project".to_string(),
        ] {
            let (st, body) = send_json(&app, get_request(&uri)).await;
            let expected = if uri.contains(other_sid) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(st, expected, "{uri}: {body}");
        }
        let (st, body) = send_json(
            &app,
            get_request(&format!("/api/sessions?project_id={proj_a}")),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let (st, body) = send_json(
            &app,
            get_request(&format!(
                "/api/sessions/search?q=%E6%B5%8B&project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn session_list_and_detail_expose_commander_flag() {
        let dir = TempDir::new("api-session-commander-flag");
        let state = state_with(&dir, Arc::new(ScriptedProvider::new(vec![])));
        let app = crate::web::router(Arc::clone(&state));
        use anthropic::types::messages::MessageParam;

        // Commander session with a transcript (`GET /api/sessions/{id}` transcript branch).
        let cmd_transcript = "commander-transcript";
        session::save_session(
            &state.session_dir,
            cmd_transcript,
            &[MessageParam::user("inspect recon scope")],
        )
        .unwrap();
        let mut meta = session_meta::SessionMeta::fresh(
            cmd_transcript,
            "指挥会话",
            dir.path().to_string_lossy().into_owned(),
        )
        .with_commander(true);
        meta.project_id = state.projects.default_project_id();
        session_meta::save(&state.session_dir, &meta).unwrap();

        // Commander session with only a meta file (`GET /api/sessions/{id}` meta-only branch).
        let cmd_meta = "commander-meta-only";
        let mut meta = session_meta::SessionMeta::fresh(
            cmd_meta,
            "指挥空会话",
            dir.path().to_string_lossy().into_owned(),
        )
        .with_commander(true);
        meta.project_id = state.projects.default_project_id();
        session_meta::save(&state.session_dir, &meta).unwrap();

        // Normal session: default `commander: false`.
        let normal_meta = "normal-meta-only";
        let mut meta = session_meta::SessionMeta::fresh(
            normal_meta,
            "普通会话",
            dir.path().to_string_lossy().into_owned(),
        );
        meta.project_id = state.projects.default_project_id();
        session_meta::save(&state.session_dir, &meta).unwrap();

        let (status, body) = send_json(&app, get_request("/api/sessions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows = body["sessions"].as_array().unwrap();
        let flag = |id: &str| -> Option<bool> {
            rows.iter()
                .find(|row| row["id"] == id)
                .and_then(|row| row["commander"].as_bool())
        };
        assert_eq!(flag(cmd_transcript), Some(true), "{body}");
        assert_eq!(flag(cmd_meta), Some(true), "{body}");
        assert_eq!(flag(normal_meta), Some(false), "{body}");

        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{cmd_transcript}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["commander"], true);

        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{cmd_meta}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["commander"], true);

        let (status, detail) =
            send_json(&app, get_request(&format!("/api/sessions/{normal_meta}"))).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["commander"], false);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slash_command_embedded_shell_enforces_project_scope() {
        let dir = TempDir::new("api-slash-scope");
        let project_cwd = dir.path().join("project");
        let skill_dir = project_cwd.join(".0xsy").join("skills").join("outscope");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: outscope\ndescription: scope test\n---\nRun: !`curl -s --max-time 2 http://127.0.0.2:9/out-of-scope`\n",
        )
        .unwrap();
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));

        let project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Scoped".into(),
                description: None,
                color: None,
                cwd: Some(project_cwd.to_string_lossy().into_owned()),
                scope: Some(crate::scope::ScopePolicy {
                    domains: vec!["127.0.0.1".into()],
                    ..Default::default()
                }),
            })
            .expect("project");
        let id = "slash-scope-sess";
        let mut meta = session_meta::SessionMeta::fresh(
            id,
            "固定标题",
            project_cwd.to_string_lossy().into_owned(),
        )
        .with_project_id(Some(project.id.clone()));
        meta.custom_title = true;
        session_meta::save(&state.session_dir, &meta).unwrap();

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "/outscope"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started", "{body}");
        wait_for_done_count(&state, &id, 1).await;

        let seen = provider.seen();
        let prompt = seen[0].messages.to_string();
        assert!(
            prompt.contains("blocked by project scope"),
            "out-of-scope embedded command must be rejected by the session project scope: {prompt}"
        );
        assert!(!prompt.contains("out-of-scope\n"), "command must not run: {prompt}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slash_command_embedded_delete_prompts_and_denial_skips_execution() {
        let dir = TempDir::new("api-slash-delete");
        let target = dir.path().join("do-not-delete.txt");
        std::fs::write(&target, "keep-me").unwrap();
        let skill_dir = dir.path().join(".0xsy").join("skills").join("rmfile");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            format!(
                "---\nname: rmfile\ndescription: delete test\n---\nDelete: !`rm -f '{}'`\n",
                target.display()
            )
        )
        .unwrap();
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let mut cfg = test_config(&dir);
        cfg.permission_mode = crate::permissions::PermissionMode::Default;
        let state = Arc::new(WebState::new(
            cfg,
            provider.clone(),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "slash-delete-sess");

        let app_post = app.clone();
        let id_post = id.clone();
        let post_task = tokio::spawn(async move {
            send_json(
                &app_post,
                post_json_request(
                    &format!("/api/sessions/{id_post}/messages"),
                    json!({"content": "/rmfile"}),
                ),
            )
            .await
        });

        let event = wait_until_permission_event(&state, &id).await;
        assert_eq!(event["tool_name"], "bash", "{event}");
        let reason = event["reason"].as_str().unwrap_or("");
        assert!(
            reason.contains("危险操作") || reason.contains("删除"),
            "delete confirmation must explain the risk: {event}"
        );
        let request_id = event["request_id"].as_str().unwrap().to_string();
        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/permission"),
                json!({"request_id": request_id, "decision": "deny"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (status, body) = post_task.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        wait_for_done_count(&state, &id, 1).await;
        assert!(target.exists(), "denied embedded delete must not run");
        let prompt = provider.seen()[0].messages.to_string();
        assert!(prompt.contains("shell command blocked"), "{prompt}");
        assert!(prompt.contains("permission denied"), "{prompt}");
    }

    #[tokio::test]
    async fn slash_command_embedded_readonly_command_runs_without_prompt() {
        let dir = TempDir::new("api-slash-readonly");
        let skill_dir = dir.path().join(".0xsy").join("skills").join("readonlyok");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: readonlyok\ndescription: read-only test\n---\nValue: !`echo slash-readonly-ok`\n",
        )
        .unwrap();
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("ok")]));
        let state = state_with(&dir, provider.clone());
        let app = crate::web::router(Arc::clone(&state));
        let id = fixed_title_session(&state, "slash-readonly-sess");

        let (status, body) = send_json(
            &app,
            post_json_request(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "/readonlyok"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        wait_for_done_count(&state, &id, 1).await;
        let prompt = provider.seen()[0].messages.to_string();
        assert!(prompt.contains("Value: slash-readonly-ok"), "{prompt}");
        let events = state.slot(&id).events.replay_since(0);
        assert!(
            !events.iter().any(|event| event["type"] == "permission_request"),
            "read-only embedded command must not prompt: {events:?}"
        );
    }
}
