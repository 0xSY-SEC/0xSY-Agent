//! HTTP + SSE handlers for the web UI API.
//!
//! Every endpoint answers JSON (`{"error": "..."}` on failures). `POST /api/sessions/{id}/messages`
//! is a delivery endpoint returning `{"accepted": "started" | "queued", "session_id": "<id>"}`
//! (200 JSON, never 409 while a run is active); run events are streamed on the session-level
//! `GET /api/sessions/{id}/events` SSE endpoint (`run_start`, `text_delta`, `thinking_delta`,
//! `assistant_message`, `tool_use_start`, `tool_result`, `subagent_event`, `turn_done`, `error`,
//! `user_message`, `done`, `tasks`, each with a monotonic `seq` and run events with `run_id`).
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
    configure_ctx, push_pending_rich, spawn_supervisor, sync_ctx_with_runtime_config,
    user_run_spec,
};
use super::{InterruptMessage, QueuedMeta, WebState};
use crate::agents::AgentRegistry;
use crate::core::AgentEvent;
use crate::session;
use crate::session_meta::{self, AttachmentInput};
use crate::skills::{SkillRegistry, expand_slash_command};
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
use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;

/// Default title for sessions without any user text yet.
pub const DEFAULT_TITLE: &str = "新对话";
/// Maximum number of characters in a session title.
const MAX_TITLE_CHARS: usize = 80;

/// Routes for the `/api` surface (state is attached by [`super::router`]).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/meta", get(meta))
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route("/api/sessions/{id}", get(get_session).delete(delete_session))
        .route("/api/sessions/{id}/messages", post(post_message))
        .route("/api/sessions/{id}/abort", post(abort_session))
        .route("/api/sessions/{id}/events", get(session_events))
        .route("/api/sessions/{id}/tasks", get(session_tasks))
        .route("/api/sessions/{id}/tasks/{task_id}/stop", post(stop_task))
        .route("/api/agents/{agent_id}/transcript", get(agent_transcript))
        .merge(super::browser_api::router())
        .merge(super::traffic_api::router())
        .merge(super::vuln_api::router())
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

// ---------------------------------------------------------------------------
// GET /api/meta
// ---------------------------------------------------------------------------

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
    let agents: Vec<Value> = agents_registry
        .list()
        .iter()
        .map(|agent| json!({"name": agent.name, "description": agent.description}))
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
        "coordinator_mode": cfg.coordinator_mode,
        "tools": tools,
        "skills": skills,
        "agents": agents,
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
fn session_summary(
    id: &str,
    title: String,
    updated_at: u64,
    message_count: usize,
    custom_title: bool,
    project_id: Option<&str>,
    project_name: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "title": title,
        "updated_at": updated_at,
        "message_count": message_count,
        "custom_title": custom_title,
        "project_id": project_id,
        "project_name": project_name,
    })
}

async fn list_sessions(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let project_filter = query
        .get("project_id")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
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
        let id = name
            .strip_suffix(".meta.json")
            .or_else(|| name.strip_suffix(".jsonl"));
        let Some(id) = id else { continue };
        if session::validate_session_id(id).is_ok() {
            ids.insert(id.to_string());
        }
    }

    let mut sessions: Vec<(String, String, u64, usize, bool, Option<String>)> = Vec::new();
    for id in &ids {
        let transcript_path = match session::transcript_path(&state.session_dir, id) {
            Ok(path) => path,
            Err(_) => continue,
        };
        let has_transcript = transcript_path.is_file();
        let meta = session_meta::load(&state.session_dir, id);
        if !has_transcript && meta.is_none() {
            continue;
        }
        let messages = if has_transcript {
            match load_transcript_values(&transcript_path) {
                Ok(Some(messages)) => messages,
                Ok(None) => {
                    if meta.is_none() {
                        continue;
                    }
                    Vec::new()
                }
                Err(err) => {
                    tracing::debug!(path = %transcript_path.display(), %err, "skipping corrupt session file");
                    continue;
                }
            }
        } else {
            Vec::new()
        };
        let mtime = if has_transcript { file_mtime_secs(&transcript_path) } else { 0 };
        let effective_project_id = state.session_project_id(meta.as_ref());
        if let Some(filter) = project_filter.as_deref() {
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
        sessions.push((
            id.clone(),
            title,
            updated_at,
            messages.len(),
            custom_title,
            effective_project_id,
        ));
    }

    sessions.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let rows: Vec<Value> = sessions
        .iter()
        .map(|(id, title, updated_at, count, custom_title, project_id)| {
            let project_name = state.project_name(project_id.as_deref());
            session_summary(
                id,
                title.clone(),
                *updated_at,
                *count,
                *custom_title,
                project_id.as_deref(),
                project_name.as_deref(),
            )
        })
        .collect();
    Json(json!({ "sessions": rows })).into_response()
}

#[derive(Debug, Deserialize, Default)]
struct CreateSessionRequest {
    #[serde(default)]
    project_id: Option<String>,
}

/// `POST /api/sessions` — compatibility alias for `POST /api/projects/{project_id}/sessions`.
/// A `project_id` is required: creating a session without a project is rejected with 400.
async fn create_session(
    State(state): State<Arc<WebState>>,
    payload: Result<Json<CreateSessionRequest>, JsonRejection>,
) -> Response {
    let body = match payload {
        Ok(Json(body)) => body,
        Err(_) => CreateSessionRequest::default(),
    };
    let Some(project_id) = body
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
    match super::project_api::create_session_for_project(&state, &project) {
        Ok(meta) => Json(json!({
            "ok": true,
            "id": meta.id,
            "title": meta.title,
            "project_id": meta.project_id,
            "cwd": meta.cwd,
        }))
        .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn get_session(State(state): State<Arc<WebState>>, Path(id): Path<String>) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    let path = match session::transcript_path(&state.session_dir, &id) {
        Ok(path) => path,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    let meta = session_meta::load(&state.session_dir, &id);
    let project_id = state.session_project_id(meta.as_ref());
    let project_name = state.project_name(project_id.as_deref());
    let cwd = state.effective_session_cwd(meta.as_ref()).to_string_lossy().into_owned();
    let slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    let mut ctx_last_tokens: Option<usize> = None;
    let mut compact_threshold = state.config_snapshot().auto_compact_threshold_tokens;
    let mut ctx_output_schema: Option<Value> = None;
    let mut ctx_structured_output: Option<Value> = None;
    if let Some(slot) = &slot {
        let guard = slot.ctx.lock().await;
        if let Some(ctx) = guard.as_ref() {
            ctx_last_tokens = ctx.last_context_tokens;
            compact_threshold = ctx.compact.auto_compact_threshold_tokens;
            ctx_output_schema = ctx.output_schema.clone();
            ctx_structured_output = ctx.structured_output.clone();
        }
    }

    match load_transcript_values(&path) {
        Ok(Some(messages)) => {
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
            let context_tokens = ctx_last_tokens.or_else(|| {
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
            Json(json!({
                "id": id,
                "title": title,
                "updated_at": updated_at,
                "messages": messages,
                "project_id": project_id.clone(),
                "project_name": project_name.clone(),
                "cwd": cwd.clone(),
                "context_tokens": context_tokens,
                "compact_threshold": compact_threshold,
                "interrupted": interrupted,
                "interrupted_reason": interrupted_reason,
                "output_schema": ctx_output_schema,
                "structured_output": ctx_structured_output,
            }))
            .into_response()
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
            Json(json!({
                "id": id,
                "title": title,
                "updated_at": updated_at,
                "messages": [],
                "project_id": project_id,
                "project_name": project_name,
                "cwd": cwd,
                "context_tokens": Value::Null,
                "compact_threshold": compact_threshold,
                "interrupted": false,
                "interrupted_reason": Value::Null,
                "output_schema": Value::Null,
                "structured_output": Value::Null,
            }))
            .into_response()
        }
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    }
}

async fn delete_session(State(state): State<Arc<WebState>>, Path(id): Path<String>) -> Response {
    match delete_session_core(&state, &id).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(response) => response,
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
    let existing_slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(id)
            .cloned()
    };
    if let Some(slot) = existing_slot {
        // Serialize deletion with POST /messages, /continue and the supervisor. Only an
        // active main run/supervisor blocks deletion with 409; background tasks are stopped
        // below instead of leaking events/auto-continue into a deleted session.
        let mut coord = slot.coord.lock().await;
        if slot.is_busy() {
            return Err(json_error(StatusCode::CONFLICT, "session is already running"));
        }
        slot.deleted.store(true, Ordering::SeqCst);
        {
            let mut sessions = state
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if sessions
                .get(id)
                .is_some_and(|current| Arc::ptr_eq(current, &slot))
            {
                sessions.remove(id);
            }
        }
        slot.cancel.store(true, Ordering::SeqCst);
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
        // Drop any pending task/subagent notifications so nothing can auto-continue or emit
        // a late message for the removed session.
        let _ = slot.tasks.drain_notifications();
        let _ = slot.tasks.drain_parent_messages();
        drop(coord);
        // Release any idle context held by the deleted slot; in-flight supervisors observe
        // `deleted` and exit without publishing events or auto-continuing.
        let _ = slot.ctx.lock().await.take();
    } else {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if sessions
            .get(id)
            .is_some_and(|slot| !slot.is_busy())
        {
            sessions.remove(id);
        }
    }
    let transcript = match session::transcript_path(&state.session_dir, id) {
        Ok(path) => path,
        Err(err) => return Err(json_error(StatusCode::BAD_REQUEST, err.to_string())),
    };
    let memory = match session::memory_path(&state.session_dir, id) {
        Ok(path) => path,
        Err(err) => return Err(json_error(StatusCode::BAD_REQUEST, err.to_string())),
    };
    {
        let _guard = super::lock_meta_io();
        for path in [
            transcript,
            memory,
            session_meta::meta_path(&state.session_dir, id),
        ] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("cannot remove {}: {err}", path.display()),
                    ));
                }
            }
        }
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
    Ok(())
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

async fn post_message(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<SendMessageRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    let Json(body) = match payload {
        Ok(json) => json,
        Err(rejection) => {
            return json_error(StatusCode::BAD_REQUEST, rejection.body_text());
        }
    };
    if body.content.trim().is_empty()
        && body.attachments.as_ref().is_none_or(|items| items.is_empty())
    {
        return json_error(StatusCode::BAD_REQUEST, "content must not be empty");
    }
    // Build the rich user `MessageParam` (and validate attachment ids / files) up front so
    // bad attachments fail with 400 before touching the session slot.
    let rich_message: Option<MessageParam> = match body.attachments.as_deref() {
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

    // "Project first, then session": a session must have been created under a project (its
    // `.meta.json` carries `project_id`) before messages are accepted. Compatibility path:
    // a caller may pass `project_id` in the body for a session id that has no meta yet.
    let body_project_id = body
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|project_id| !project_id.is_empty())
        .map(str::to_string);
    if session_meta::load(&state.session_dir, &id).is_none() && body_project_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "project_id is required; create a project first (create a session via POST /api/projects/{project_id}/sessions)",
        );
    }
    if let Some(project_id) = body_project_id.as_deref() {
        if state.projects.get(project_id).is_none() {
            return json_error(StatusCode::NOT_FOUND, format!("project not found: {project_id}"));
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
    // Serialize the idle/busy decision with the per-slot supervisor.
    let mut coord = slot.coord.lock().await;
    if slot.is_deleted() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    if slot.active.load(Ordering::SeqCst) {
        // A run (or the supervisor's transition between runs) owns the session.
        if let Some(message) = rich_message {
            // Rich messages with attachments run as their own next user turn after the
            // current run finishes (never flattened into the string inbox).
            push_pending_rich(&slot, message, client_id, body.mode.as_deref().unwrap_or("queue"));
            if let Some(model) = requested_model {
                coord.pending_model = Some(model);
            }
            if let Some(level) = reasoning_effort {
                coord.pending_effort = Some(level);
            }
            drop(coord);
            return Json(json!({ "accepted": "queued", "session_id": id })).into_response();
        }
        let skills = SkillRegistry::new(&state.cwd);
        let expanded = expand_slash_command(&skills, &state.cwd, &content)
            .await
            .unwrap_or(content);
        match mode {
            MessageMode::Queue => {
                slot.inbox.lock().await.push(expanded.clone());
                slot.queued_meta
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push_back(QueuedMeta { content: expanded, client_id });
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
                    content: expanded,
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

    // Idle: claim the slot and start a `trigger:"user"` run immediately. Set `running` and
    // clear `cancel` before the async setup so an abort arriving after this point is honored
    // rather than overwritten by the supervisor.
    slot.active.store(true, Ordering::SeqCst);
    slot.cancel.store(false, Ordering::SeqCst);
    slot.running.store(true, Ordering::SeqCst);
    let existing = { slot.ctx.lock().await.take() };
    let mut ctx = match existing {
        Some(ctx) => ctx,
        None => match build_context(&state, &id, &slot) {
            Ok(ctx) => ctx,
            Err(err) => {
                slot.running.store(false, Ordering::SeqCst);
                slot.active.store(false, Ordering::SeqCst);
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, err);
            }
        },
    };
    configure_ctx(&state, &id, &slot, &mut ctx);
    // Apply hot-reloaded runtime settings to a reused context before this run's explicit
    // per-request overrides (which must win for this session).
    sync_ctx_with_runtime_config(&state, &slot, &mut ctx);
    // Session overrides stay on the slot's in-memory context so subsequent turns keep them.
    apply_effort_override(&mut ctx, reasoning_effort);
    if let Some(model) = requested_model {
        if let Err(err) = apply_model_override(&mut ctx, &model) {
            *slot.ctx.lock().await = Some(ctx);
            slot.running.store(false, Ordering::SeqCst);
            slot.active.store(false, Ordering::SeqCst);
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, err);
        }
    }
    if let Some(message) = rich_message {
        ctx.begin_user_turn_param(message);
        let spec = user_run_spec(client_id);
        drop(coord);
        spawn_supervisor(
            Arc::clone(&state),
            id.clone(),
            Arc::clone(&slot),
            ctx,
            Some(spec),
        );
        return Json(json!({ "accepted": "started", "session_id": id })).into_response();
    }
    let expanded = match expand_slash_command(&ctx.skills, &ctx.cwd, &content).await {
        Some(expanded) => expanded,
        None => content,
    };
    ctx.begin_user_turn(expanded);
    let spec = user_run_spec(client_id);
    drop(coord);
    spawn_supervisor(
        Arc::clone(&state),
        id.clone(),
        Arc::clone(&slot),
        ctx,
        Some(spec),
    );
    Json(json!({ "accepted": "started", "session_id": id })).into_response()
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

async fn abort_session(State(state): State<Arc<WebState>>, Path(id): Path<String>) -> Response {
    if let Err(response) = validate_id(&id) {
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
    let was_running = match slot {
        Some(slot) if slot.running.load(Ordering::SeqCst) => {
            slot.cancel.store(true, Ordering::SeqCst);
            true
        }
        _ => false,
    };
    Json(json!({ "ok": true, "was_running": was_running })).into_response()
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

/// Session-level event stream. `?since=<seq>` first replays buffered events with `seq > since`
/// (in order), then streams live events; without `since` only live events are sent. Every
/// frame carries `id: <seq>`. A lagging broadcast receiver closes the stream so the client
/// reconnects with `since=<lastSeq>`.
async fn session_events(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if let Err(response) = validate_id(&id) {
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
    // Creating the slot also kicks off its task watcher (initial `tasks` snapshot).
    let slot = state.slot(&id);
    // Subscribe before reading the replay snapshot; dedupe by sequence below.
    let mut rx = slot.events.subscribe();
    let replay = match since {
        Some(seq) => slot.events.replay_since(seq),
        None => Vec::new(),
    };
    let (out_tx, out_rx) = mpsc::channel::<Result<Event, Infallible>>(256);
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
            match rx.recv().await {
                Ok(value) => {
                    if let Some(item) = emit(value, &mut last_seq)
                        && out_tx.send(item).await.is_err()
                    {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    // Recover missed events from the persistent session ring buffer instead of
                    // dropping the SSE connection (e.g. when many subagents stream concurrently
                    // or a browser tab was throttled in the background). `emit` deduplicates any
                    // events already covered by `last_seq` and skips backlog items still inside
                    // `rx` that were just replayed. `replay_since` and broadcast share capacity,
                    // so events newer than last_seq cannot be lost in both buffers at once.
                    tracing::debug!(session_id = %id, skipped, "session event subscriber lagged; recovering from ring buffer");
                    for value in events_log.replay_since(last_seq) {
                        if let Some(item) = emit(value, &mut last_seq)
                            && out_tx.send(item).await.is_err()
                        {
                            return;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return,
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
        "turns": task.turns,
        "input_tokens": task.input_tokens,
        "output_tokens": task.output_tokens,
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
async fn session_tasks(State(state): State<Arc<WebState>>, Path(id): Path<String>) -> Response {
    if let Err(response) = validate_id(&id) {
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
/// cancel flag; a running task transitions to `killed`). Unknown task → 404; invalid session
/// or task id → 400; an already terminal task answers `was_running: false`.
async fn stop_task(
    State(state): State<Arc<WebState>>,
    Path((id, task_id)): Path<(String, String)>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if !is_valid_agent_id(&task_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid task id");
    }
    let slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    let Some(slot) = slot else {
        return json_error(StatusCode::NOT_FOUND, "task not found");
    };
    let Some(task) = slot.tasks.get(&task_id) else {
        return json_error(StatusCode::NOT_FOUND, "task not found");
    };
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
    Json(json!({ "ok": true, "was_running": was_running })).into_response()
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

/// Read a persisted subagent transcript (`<agent_id>.jsonl`, one raw Anthropic
/// `MessageParam` JSON object per line) and its metadata (`<agent_id>.json`).
///
/// * Invalid agent id → `400 {"error":"invalid agent id"}`;
/// * missing transcript → `404 {"error":"transcript not found"}`;
/// * malformed JSONL line → `500 {"error":"invalid transcript line N: ..."}`;
/// * missing, unreadable or corrupt metadata → `"meta": null` (never fails the request).
///
/// Works for every persisted child: synchronous subagents (written before `run_subagent`
/// returns) and completed/killed background subagents.
async fn agent_transcript(
    State(state): State<Arc<WebState>>,
    Path(agent_id): Path<String>,
) -> Response {
    if !is_valid_agent_id(&agent_id) {
        return json_error(StatusCode::BAD_REQUEST, "invalid agent id");
    }
    let dir = state.transcript_dir();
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
