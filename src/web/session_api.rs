//! Session-management endpoints (design doc §14.3):
//!
//! * `POST /api/sessions/{id}/rename` — manual title rename (`custom_title: true`);
//! * `GET /api/sessions/search?q=...&limit=...` — title + plain-text body search (never base64);
//! * `POST /api/sessions/{id}/fork` — non-destructive checkpoint branch into a new session
//!   (serialized with deletion; repairs dangling `tool_use` blocks in the copied prefix);
//! * `POST /api/sessions/{id}/continue` — repair dangling `tool_use` blocks and resume the
//!   run; returns 409 while the session is active or when an idle session is not interrupted.
//!
//! This router contains only brand-new paths and must be merged before `api::router()`
//! (which ends with a `/api/{*rest}` fallback).

use super::api::{
    extract_title, json_error, load_transcript_values, load_transcript_values_lenient,
    query_project_id, session_operation_lock, session_slot_deleted, validate_scope_filter,
    validate_session_project_scope, visible_messages_for_text,
};
use super::runner::{
    build_context, configure_ctx, run_spec, spawn_supervisor, sync_ctx_with_runtime_config,
};
use super::WebState;
use crate::session;
use crate::session_meta::{self, SessionMeta};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

/// Routes owned by session management (state attached by `web::router`).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/sessions/{id}/rename", post(rename_session))
        .route("/api/sessions/search", get(search_sessions))
        .route("/api/sessions/{id}/fork", post(fork_session))
        .route("/api/sessions/{id}/continue", post(continue_session))
}

fn validate_id(id: &str) -> Result<(), Response> {
    session::validate_session_id(id)
        .map_err(|err| json_error(StatusCode::BAD_REQUEST, err.to_string()))
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mtime_secs(path: &std::path::Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map(unix_secs)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/rename
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RenameRequest {
    title: String,
}

async fn rename_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    payload: Result<Json<RenameRequest>, JsonRejection>,
) -> Response {
    if let Err(response) = validate_id(&id) {
        return response;
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query_project_id(&query).as_deref())
    {
        return response;
    }
    // Serialize rename with session deletion so a rename can never recreate meta after the
    // session was removed.
    let op_lock = session_operation_lock(&state.session_dir, &id);
    let _op_guard = op_lock.lock().await;
    let Json(body) = match payload {
        Ok(json) => json,
        Err(rejection) => return json_error(StatusCode::BAD_REQUEST, rejection.body_text()),
    };
    let title = body.title.trim();
    if title.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "title must not be empty");
    }
    if title.chars().count() > session_meta::MAX_RENAME_CHARS {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("title must be at most {} characters", session_meta::MAX_RENAME_CHARS),
        );
    }

    let meta_exists = session_meta::meta_path(&state.session_dir, &id).is_file();
    let transcript_exists = session::transcript_path(&state.session_dir, &id)
        .map(|path| path.is_file())
        .unwrap_or(false);
    if !meta_exists && !transcript_exists {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }

    let fallback_messages = session::load_session_tolerant(&state.session_dir, &id).unwrap_or_default();
    // Serialize the read-modify-write with auto-title persistence so a manual rename can
    // never be clobbered by (or clobber) a concurrent background title update.
    let meta = {
        let _guard = super::lock_meta_io();
        let mut meta =
            session_meta::load_or_derive(&state.session_dir, &id, &fallback_messages);
        meta.id = id.clone();
        meta.title = title.to_string();
        meta.custom_title = true;
        meta.title_auto = true;
        let valid_project = meta
            .project_id
            .as_deref()
            .is_some_and(|project_id| state.projects.get(project_id).is_some());
        if !valid_project {
            meta.project_id = state.session_project_id(Some(&meta));
        }
        if meta.cwd.is_empty() {
            meta.cwd = state
                .effective_session_cwd(Some(&meta))
                .to_string_lossy()
                .into_owned();
        }
        meta.updated_at_ms = session_meta::now_unix_ms();
        if let Err(err) = session_meta::save(&state.session_dir, &meta) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, err);
        }
        meta
    };
    Json(json!({
        "ok": true,
        "id": id,
        "title": meta.title,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /api/sessions/search?q=<query>&limit=<n>
// ---------------------------------------------------------------------------

/// Number of characters of context before and after the first match in `snippet`.
const SNIPPET_CONTEXT_CHARS: usize = 40;

/// Build a snippet around `char_pos` (character index in `text`) with ~40 chars on either
/// side. Never slices by raw byte offset on non-boundaries.
fn make_snippet(text: &str, char_pos: usize, needle_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let center = char_pos.min(chars.len());
    let start = center.saturating_sub(SNIPPET_CONTEXT_CHARS);
    let end = (center + needle_chars + SNIPPET_CONTEXT_CHARS).min(chars.len());
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.extend(chars[start..end].iter());
    if end < chars.len() {
        out.push('…');
    }
    out
}

/// First match of `needle_lower` inside `hay`: `(char_pos_in_hay, match_count)`.
/// `char_pos_in_hay` is mapped back to character indices of the original `hay` by counting
/// chars of the lowercase slice prefix (robust for CJK and multi-byte UTF-8).
fn find_in_text(hay: &str, needle_lower: &str) -> Option<(usize, usize)> {
    if needle_lower.is_empty() {
        return None;
    }
    let lower = hay.to_lowercase();
    let mut count = 0usize;
    let mut first_char_pos = None;
    for (byte_idx, _) in lower.match_indices(needle_lower) {
        if first_char_pos.is_none() {
            first_char_pos = Some(lower[..byte_idx].chars().count());
        }
        count += 1;
    }
    first_char_pos.map(|pos| (pos, count))
}

/// Maximum candidates scanned per search request after project filtering and newest-first
/// sorting. Keeps a single search bounded on very large session directories while ensuring
/// project filtering happens before any truncation.
const MAX_SEARCH_SCAN: usize = 2000;

struct SearchCandidate {
    id: String,
    meta: Option<SessionMeta>,
    transcript_path: Option<PathBuf>,
    effective_project_id: Option<String>,
    updated_at: u64,
}

async fn search_sessions(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let limit = match query.get("limit").map(|raw| raw.trim()) {
        None | Some("") => 30,
        Some(raw) => match raw.parse::<usize>() {
            Ok(0) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid `limit` `{raw}` (expected an integer between 1 and 100)"),
                );
            }
            Ok(n) => n.min(100),
            Err(_) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid `limit` `{raw}` (expected an integer between 1 and 100)"),
                );
            }
        },
    };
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
        Ok((project, session)) => (project, session),
        Err(response) => return response,
    };
    let q = query.get("q").map(|s| s.trim()).unwrap_or("");
    if q.is_empty() {
        return Json(json!({ "results": [] })).into_response();
    }

    let needle_lower = q.to_lowercase();
    let needle_chars = q.chars().count();

    // All file I/O (directory scan, meta loads, transcript reads) runs on the blocking pool.
    let task_state = Arc::clone(&state);
    let outcome = tokio::task::spawn_blocking(move || {
        search_sessions_blocking(
            &task_state,
            &needle_lower,
            needle_chars,
            limit,
            project_filter.as_deref(),
            session_filter.as_deref(),
        )
    })
    .await;
    match outcome {
        Ok(Ok(results)) => Json(json!({ "results": results })).into_response(),
        Ok(Err(err)) => json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("session search task failed: {err}"),
        ),
    }
}

fn search_sessions_blocking(
    state: &WebState,
    needle_lower: &str,
    needle_chars: usize,
    limit: usize,
    project_filter: Option<&str>,
    session_filter: Option<&str>,
) -> Result<Vec<Value>, String> {
    let read_dir = match std::fs::read_dir(&state.session_dir) {
        Ok(read_dir) => read_dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!("cannot read session directory: {err}"));
        }
    };

    // Candidate ids are the union of transcript-backed (`<id>.jsonl`) and meta-only
    // (`<id>.meta.json`) sessions so both kinds are searchable.
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
        if session::is_precompact_archive_file_name(name) {
            continue;
        }
        let id = name
            .strip_suffix(".meta.json")
            .or_else(|| name.strip_suffix(&format!(".{}", session::SESSION_TRANSCRIPT_EXT)));
        let Some(id) = id else {
            continue;
        };
        if session::validate_session_id(id).is_ok() {
            ids.insert(id.to_string());
        }
    }

    // Apply the project filter *before* sorting/truncation, then order newest-first exactly
    // like `GET /api/sessions` (`updated_at` = max(meta.updated_at, file mtime), tie id asc).
    let mut candidates: Vec<SearchCandidate> = Vec::new();
    for id in ids {
        if let Some(session_id) = session_filter
            && id.as_str() != session_id
        {
            continue;
        }
        let meta = session_meta::load(&state.session_dir, &id);
        let effective_project_id = state.session_project_id(meta.as_ref());
        if let Some(filter) = project_filter {
            if effective_project_id.as_deref() != Some(filter) {
                continue;
            }
        }
        let transcript = session::transcript_path(&state.session_dir, &id)
            .ok()
            .filter(|path| path.is_file());
        let meta_file = session_meta::meta_path(&state.session_dir, &id);
        if transcript.is_none() && meta.is_none() {
            continue;
        }
        let mtime = transcript
            .as_deref()
            .map(mtime_secs)
            .unwrap_or(0)
            .max(mtime_secs(&meta_file));
        let updated_at = match &meta {
            Some(meta) if meta.updated_at_ms > 0 => (meta.updated_at_ms / 1000).max(mtime),
            _ => mtime,
        };
        candidates.push(SearchCandidate {
            id,
            meta,
            transcript_path: transcript,
            effective_project_id,
            updated_at,
        });
    }
    candidates.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then_with(|| a.id.cmp(&b.id)));

    let mut results: Vec<Value> = Vec::new();
    for candidate in candidates.into_iter().take(MAX_SEARCH_SCAN) {
        if results.len() >= limit {
            break;
        }
        // Meta-only sessions (created but no message sent) have no transcript yet; they are
        // still matched by their meta title.
        let raw_messages: Vec<Value> = match &candidate.transcript_path {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(raw_text) => raw_text
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .collect(),
                Err(err) if candidate.meta.is_some() => {
                    tracing::debug!(%err, path = %path.display(), "cannot read session transcript during search");
                    Vec::new()
                }
                Err(_) => continue,
            },
            None if candidate.meta.is_some() => Vec::new(),
            None => continue,
        };
        let title = match &candidate.meta {
            Some(m) if !m.title.trim().is_empty() => m.title.clone(),
            _ => extract_title(&raw_messages),
        };

        let mut match_count = 0usize;
        let mut title_match: Option<usize> = None;
        if let Some((char_pos, count)) = find_in_text(&title, needle_lower) {
            match_count += count;
            title_match = Some(char_pos);
        }

        let mut body_snippet: Option<String> = None;
        for message in &raw_messages {
            let raw = session_meta::searchable_text_from_value(message);
            let text = if message.get("role").and_then(Value::as_str) == Some("user") {
                super::api::user_visible_text(&raw).unwrap_or_default()
            } else {
                raw
            };
            if text.is_empty() {
                continue;
            }
            if let Some((char_pos, count)) = find_in_text(&text, needle_lower) {
                match_count += count;
                if body_snippet.is_none() {
                    body_snippet = Some(make_snippet(&text, char_pos, needle_chars));
                }
            }
        }

        if match_count == 0 {
            continue;
        }
        let snippet = body_snippet.unwrap_or_else(|| {
            let char_pos = title_match.unwrap_or(0);
            make_snippet(&title, char_pos, needle_chars)
        });
        let project_name = state.project_name(candidate.effective_project_id.as_deref());
        let commander = candidate.meta.as_ref().is_some_and(|meta| meta.commander);
        results.push(json!({
            "id": candidate.id,
            "title": title,
            "snippet": snippet,
            "updated_at": candidate.updated_at,
            "match_count": match_count,
            "project_id": candidate.effective_project_id,
            "project_name": project_name,
            "commander": commander,
        }));
    }
    Ok(results)
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/fork
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ForkRequest {
    message_index: usize,
    #[serde(default)]
    include_message: Option<bool>,
    #[serde(default)]
    title: Option<String>,
}

async fn fork_session(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    payload: Result<Json<ForkRequest>, JsonRejection>,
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
    // Serialize with session deletion (and first-message claims) so a fork can never read a
    // session that is being removed or resurrect files after deletion won.
    let op_lock = session_operation_lock(&state.session_dir, &id);
    let _op_guard = op_lock.lock().await;
    if session_slot_deleted(&state, &id) {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let path = match session::transcript_path(&state.session_dir, &id) {
        Ok(path) => path,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    if !path.exists() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let custom = body.title.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(custom) = custom
        && custom.chars().count() > session_meta::MAX_RENAME_CHARS
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!(
                "title must be at most {} characters",
                session_meta::MAX_RENAME_CHARS
            ),
        );
    }
    // Parse the same non-empty JSON lines `GET /api/sessions/{id}` exposes so `message_index`
    // indexes into exactly that `messages` array (`from_raw` keeps every line 1:1).
    let Ok(Some(raw_values)) = load_transcript_values(&path) else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "cannot read transcript");
    };
    let messages: Vec<anthropic::types::messages::MessageParam> = raw_values
        .into_iter()
        .map(anthropic::types::messages::MessageParam::from_raw)
        .collect();

    if body.message_index > messages.len() {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!(
                "message_index {} out of range (messages length {})",
                body.message_index,
                messages.len()
            ),
        );
    }

    let end = if body.include_message.unwrap_or(false) {
        body.message_index.saturating_add(1).min(messages.len())
    } else {
        body.message_index
    };
    let mut prefix: Vec<anthropic::types::messages::MessageParam> = messages[..end].to_vec();
    // A fork cut at an assistant `tool_use` (or an already-broken history) must never leave a
    // dangling tool_use without its matching tool_result: fill missing results with the same
    // `is_error` interruption placeholder `POST /continue` uses so the new branch is valid
    // for the next model call immediately.
    session_meta::repair_dangling_tool_results(&mut prefix);

    let orig_meta = session_meta::load(&state.session_dir, &id).unwrap_or_else(|| {
        let visible = visible_messages_for_text(&messages);
        session_meta::load_or_derive(&state.session_dir, &id, &visible)
    });
    let custom_title = custom.is_some();
    let title: String = match custom {
        Some(custom) => custom.to_string(),
        None => format!("{} (分支)", orig_meta.title)
            .chars()
            .take(session_meta::MAX_TITLE_CHARS)
            .collect(),
    };

    let new_id = session::new_session_id();
    if let Err(err) = session::save_session(&state.session_dir, &new_id, &prefix) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string());
    }
    // Deliberately do NOT call `session::update_session_index`: forking must not steal the
    // cwd's `--continue` target from the original session.

    let now = session_meta::now_unix_ms();
    let project_id = state.session_project_id(Some(&orig_meta));
    let cwd = if orig_meta.cwd.trim().is_empty() {
        state
            .effective_session_cwd(Some(&orig_meta))
            .to_string_lossy()
            .into_owned()
    } else {
        orig_meta.cwd.clone()
    };
    let meta = SessionMeta {
        id: new_id.clone(),
        title: title.clone(),
        custom_title,
        title_auto: true,
        title_user_messages: session_meta::count_user_text_messages(&prefix),
        cwd,
        created_at_ms: now,
        updated_at_ms: now,
        forked_from: Some(id.clone()),
        project_id,
        last_context_tokens: None,
        engagement_mode: orig_meta.engagement_mode,
        scope: orig_meta.scope.clone(),
        model: orig_meta.model.clone(),
        commander: orig_meta.commander,
    };
    if let Err(err) = session_meta::save(&state.session_dir, &meta) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, err);
    }

    Json(json!({
        "session_id": new_id,
        "title": title,
        "copied_messages": prefix.len(),
        "project_id": meta.project_id,
        "cwd": meta.cwd,
        "engagement_mode": meta.engagement_mode.as_str(),
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// POST /api/sessions/{id}/continue
// ---------------------------------------------------------------------------

async fn continue_session(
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
    // Serialize with session deletion (and first-message claims) so continue cannot start a
    // run while files are being removed or resurrect a deleted session.
    let op_lock = session_operation_lock(&state.session_dir, &id);
    let _op_guard = op_lock.lock().await;
    let path = match session::transcript_path(&state.session_dir, &id) {
        Ok(path) => path,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err.to_string()),
    };
    if !path.exists() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    let raw_values = match load_transcript_values_lenient(&path) {
        Ok(Some((values, _corrupt))) => values,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "session not found"),
        Err(err) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, err),
    };
    // Continuation is only valid for an interrupted history (trailing user message,
    // unanswered tool_result or dangling assistant tool_use), matching the `interrupted`
    // flag reported by `GET /api/sessions/{id}`.
    let interrupted = session_meta::is_interrupted_values(&raw_values);
    let mut messages: Vec<anthropic::types::messages::MessageParam> = raw_values
        .into_iter()
        .filter(|value| value.get("role").and_then(Value::as_str).is_some())
        .map(anthropic::types::messages::MessageParam::from_raw)
        .collect();

    let existing_slot = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    };
    let slot = match existing_slot {
        Some(slot) => slot,
        None => {
            // Reject an idle, non-interrupted continuation before creating a runtime slot
            // (and its background task watcher) for a request that cannot start a run.
            if !interrupted {
                return json_error(
                    StatusCode::CONFLICT,
                    "session is not interrupted; nothing to continue",
                );
            }
            state.slot(&id)
        }
    };
    let coord = slot.coord.lock().await;
    if slot.is_deleted() {
        return json_error(StatusCode::NOT_FOUND, "session not found");
    }
    if slot.active.load(Ordering::SeqCst) {
        // A run (or supervisor transition) currently owns the session. Never inject the
        // synthetic CONTINUE_PROMPT into the inbox mid-tool-loop: it would be merged into a
        // trailing tool_result user message and derail the active plan. The client must wait
        // for the run to finish (or abort it) before sending an explicit continuation.
        return json_error(StatusCode::CONFLICT, "session is already running");
    }
    if !interrupted {
        // Idle and not interrupted: there is nothing to resume; a continuation would burn
        // tokens asking the model to invent work.
        return json_error(StatusCode::CONFLICT, "session is not interrupted; nothing to continue");
    }
    session_meta::repair_dangling_tool_results(&mut messages);

    // Idle: restore context (from slot or built from config + disk transcript) with the
    // repaired message history and start a continuation run directly. Starting directly
    // avoids the failed-round repair/merge that `AgentContext::begin_user_turn` performs for a
    // new user prompt, which would otherwise wrap this repaired history.
    let existing = { slot.ctx.lock().await.take() };
    let mut ctx = match existing {
        Some(ctx) => ctx,
        None => match build_context(&state, &id, &slot) {
            Ok(ctx) => ctx,
            Err(err) => {
                drop(coord);
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, err);
            }
        },
    };
    ctx.messages = messages;
    let last_idx = ctx.messages.len().checked_sub(1);
    let need_prompt = match last_idx {
        Some(idx) if ctx.messages[idx].kind() == "user" => {
            if !session_meta::user_message_has_text(&ctx.messages[idx]) {
                session_meta::append_text_to_user_message(
                    &mut ctx.messages[idx],
                    session_meta::CONTINUE_PROMPT,
                );
            }
            false
        }
        _ => true,
    };
    if need_prompt {
        ctx.push_user_message(session_meta::CONTINUE_PROMPT);
    }

    if let Err(err) = session::save_session(&state.session_dir, &id, &ctx.messages) {
        tracing::warn!(session_id = %id, %err, "failed to persist repaired transcript before continue");
    }
    configure_ctx(&state, &id, &slot, &mut ctx);
    sync_ctx_with_runtime_config(&state, &slot, &mut ctx);
    slot.cancel.store(false, Ordering::SeqCst);
    slot.active.store(true, Ordering::SeqCst);
    slot.running.store(true, Ordering::SeqCst);
    let spec = run_spec("continuation", None);
    drop(coord);
    spawn_supervisor(
        Arc::clone(&state),
        id.clone(),
        Arc::clone(&slot),
        ctx,
        Some(spec),
    );

    Json(json!({ "ok": true, "session_id": id })).into_response()
}

/// Helper used by tests to find tool_use ids in history.
#[cfg(test)]
fn history_tool_result_ids(
    messages: &[anthropic::types::messages::MessageParam],
) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for m in messages {
        if m.kind() != "user" {
            continue;
        }
        if let Some(content) = m.content() {
            if let anthropic::types::messages::MessageContentParam::Blocks(blocks) = &*content {
                for b in blocks {
                    if let anthropic::types::messages::ContentBlockParam::ToolResult(t) = b {
                        out.insert(t.tool_use_id.clone());
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{
        ScriptedProvider, ScriptedReply, TempDir, end_turn_reply,
    };
    use crate::config::Config;
    use crate::core::AgentContext;
    use crate::mcp::McpManager;
    use crate::providers::{
        LlmError, LlmProvider, LlmTurnRequest, LlmTurnResponse, TextCallback, ThinkingCallback,
    };
    use crate::tools::ToolRegistry;
    use anthropic::types::messages::{ContentBlockParam, MessageContentParam, MessageParam};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::json;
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
        config: Config,
        provider: Arc<dyn LlmProvider>,
        tools: ToolRegistry,
    ) -> Arc<WebState> {
        Arc::new(WebState::new(
            config,
            provider,
            Arc::new(tools),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    fn app_for(state: &Arc<WebState>) -> Router {
        // Mirror production merge order: management + project routes before api's catch-all.
        Router::new()
            .merge(super::router())
            .merge(super::super::project_api::router())
            .merge(super::super::api::router())
            .with_state(Arc::clone(state))
    }

    fn get_req(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn post_req(uri: &str, body: Value) -> Request<Body> {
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

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
        (status, val)
    }

    /// Create a session under the default project through the project API.
    async fn create_session(app: &Router) -> String {
        let (st, list) = send(app, get_req("/api/projects")).await;
        assert_eq!(st, StatusCode::OK, "{list}");
        let project_id = list["projects"][0]["id"].as_str().expect("default project id").to_string();
        let (st, body) = send(app, post_empty(&format!("/api/projects/{project_id}/sessions"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        body["id"].as_str().expect("session id").to_string()
    }

    async fn wait_until(mut cond: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait_for_done(state: &Arc<WebState>, id: &str, after_seq: u64) -> Vec<Value> {
        let ok = wait_until(
            || {
                state
                    .slot(id)
                    .events
                    .replay_since(after_seq)
                    .iter()
                    .any(|e| e["type"] == "done")
            },
            Duration::from_secs(5),
        )
        .await;
        let events = state.slot(id).events.replay_since(after_seq);
        assert!(ok, "timed out waiting for done in {id}: {events:?}");
        events
    }

    #[tokio::test]
    async fn rename_sets_custom_title_and_list_sessions_keeps_it() {
        let dir = TempDir::new("rename");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("回复"),
            end_turn_reply("第二轮回复"),
        ]));
        let state = state_with(test_config(&dir), provider.clone(), ToolRegistry::new());
        let app = app_for(&state);
        let id = create_session(&app).await;

        // Invalid ids and invalid titles → 400.
        let (st, _) = send(&app, post_req("/api/sessions/bad%20id/rename", json!({"title":"x"}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        for bad_title in [json!("   "), json!("字".repeat(201)), json!("")] {
            let (st, _) = send(
                &app,
                post_req(&format!("/api/sessions/{id}/rename"), json!({"title": bad_title})),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_title}");
        }

        // Rename before any message exists still persists custom title.
        let (st, body) = send(
            &app,
            post_req(&format!("/api/sessions/{id}/rename"), json!({"title": "  我的自定义标题  "})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["id"], id);
        assert_eq!(body["title"], "我的自定义标题");

        // 200-char title accepted.
        let ok200 = "长".repeat(200);
        let (st, _) = send(
            &app,
            post_req(&format!("/api/sessions/{id}/rename"), json!({"title": ok200})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let _ = send(
            &app,
            post_req(&format!("/api/sessions/{id}/rename"), json!({"title": "我的自定义标题"})),
        )
        .await;

        // Run first turn: custom title must NOT be overwritten by auto-title or fallback.
        let before = state.slot(&id).events.last_seq();
        let (st, _) = send(
            &app,
            post_req(&format!("/api/sessions/{id}/messages"), json!({"content": "原始问题文本"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let events = wait_for_done(&state, &id, before).await;
        assert!(events.iter().any(|e| e["type"] == "done" && e["ok"] == true));

        // Give any hypothetical spawned background task a moment to misbehave.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(provider.seen().len(), 1, "custom title must not trigger title LLM call");

        let meta = session_meta::load(&state.session_dir, &id).unwrap();
        assert_eq!(meta.title, "我的自定义标题");
        assert!(meta.custom_title);
        assert!(meta.title_auto);

        let (st, list) = send(&app, get_req("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK);
        let row = list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .expect("session in list");
        assert_eq!(row["title"], "我的自定义标题");
        assert_eq!(row["custom_title"], true);

        let (st, detail) = send(&app, get_req(&format!("/api/sessions/{id}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(detail["title"], "我的自定义标题");

        // A later user turn must still never trigger an automatic title request.
        let before = state.slot(&id).events.last_seq();
        let (st, _) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "补充：端口应该是 9999"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let events = wait_for_done(&state, &id, before).await;
        assert!(events.iter().any(|e| e["type"] == "done" && e["ok"] == true));
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(
            provider.seen().len(),
            2,
            "manual title must never trigger an extra title LLM call"
        );
        let meta = session_meta::load(&state.session_dir, &id).unwrap();
        assert_eq!(meta.title, "我的自定义标题");
        assert!(meta.custom_title);
    }

    #[tokio::test]
    async fn auto_title_generates_after_first_run_and_publishes_session_meta_event() {
        let dir = TempDir::new("auto-title");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("好的，登录报错是因为 token 过期。"),
            end_turn_reply("「修复登录过期」。\n忽略我"),
        ]));
        let state = state_with(test_config(&dir), provider.clone(), ToolRegistry::new());
        let app = app_for(&state);
        let id = create_session(&app).await;

        let before = state.slot(&id).events.last_seq();
        let (st, body) = send(
            &app,
            post_req(&format!("/api/sessions/{id}/messages"), json!({"content": "登录报错 token 过期怎么修"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["accepted"], "started");
        wait_for_done(&state, &id, before).await;

        // Poll up to 2s for meta.title update by background task.
        let updated = wait_until(
            || {
                session_meta::load(&state.session_dir, &id)
                    .is_some_and(|m| m.title == "修复登录过期")
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(updated, "meta title was not auto-generated in 2s");

        let meta = session_meta::load(&state.session_dir, &id).unwrap();
        assert_eq!(meta.title, "修复登录过期");
        assert!(!meta.custom_title);
        assert!(meta.title_auto, "title_auto persisted to avoid re-generation");
        assert_eq!(
            meta.title_user_messages, 1,
            "user message count persisted when the title request was scheduled"
        );

        // `session_meta` event published on session stream.
        let has_event = wait_until(
            || {
                state.slot(&id).events.replay_since(0).iter().any(|e| {
                    e["type"] == "session_meta"
                        && e["session_id"] == id
                        && e["title"] == "修复登录过期"
                })
            },
            Duration::from_secs(1),
        )
        .await;
        assert!(has_event, "expected session_meta event in {:?}", state.slot(&id).events.replay_since(0));

        // Exactly one title request made, with reasoning_effort "none", no tools, short prompt.
        let seen = provider.seen();
        assert_eq!(seen.len(), 2, "one conversation turn + one title request: {seen:?}");
        assert_eq!(seen[1].reasoning_effort.as_deref(), Some("none"));
        assert!(seen[1].tool_names.is_empty());
        assert!(seen[1].messages.to_string().contains("不要引号"));
    }

    #[tokio::test]
    async fn web_run_records_usage_with_project_title_and_run_id_and_auto_title_usage() {
        let dir = TempDir::new("web-usage-attribution");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("好的，已排查登录报错。"),
            end_turn_reply("「登录报错排查」"),
        ]));
        let state = state_with(test_config(&dir), provider.clone(), ToolRegistry::new());
        let app = app_for(&state);
        let id = create_session(&app).await;

        // Give the session a real title before the run so configure_ctx snapshots it.
        let mut meta = session_meta::load(&state.session_dir, &id).unwrap();
        meta.title = "登录报错排查".to_string();
        session_meta::save(&state.session_dir, &meta).unwrap();
        let project_id = meta.project_id.clone().expect("session belongs to a project");
        let project_name = state.projects.get(&project_id).unwrap().name;

        let before = state.slot(&id).events.last_seq();
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "登录报错 token 过期怎么修"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        wait_for_done(&state, &id, before).await;

        // The background auto-title call records a `title.auto` usage entry after its debounce.
        let title_recorded = wait_until(
            || {
                state
                    .usage
                    .query_all(&crate::usage::UsageFilter::default())
                    .iter()
                    .any(|record| record.source == crate::usage::UsageSource::TitleAuto)
            },
            Duration::from_secs(3),
        )
        .await;
        assert!(title_recorded, "auto-title usage record was not written");

        let records = state.usage.query_all(&crate::usage::UsageFilter::default());
        let main = records
            .iter()
            .find(|record| record.source == crate::usage::UsageSource::ChatMain)
            .expect("chat.main usage record");
        assert_eq!(main.agent_id.as_deref(), Some("main"));
        assert_eq!(main.agent_type.as_deref(), Some("main"));
        assert_eq!(main.session_id.as_deref(), Some(id.as_str()));
        assert_eq!(main.session_title.as_deref(), Some("登录报错排查"));
        assert_eq!(main.run_id.as_deref(), Some("r-1"));
        assert_eq!(main.project_id.as_deref(), Some(project_id.as_str()));
        assert_eq!(main.project_name.as_deref(), Some(project_name.as_str()));

        let title = records
            .iter()
            .find(|record| record.source == crate::usage::UsageSource::TitleAuto)
            .expect("title.auto usage record");
        assert_eq!(title.agent_id.as_deref(), Some("auto-title"));
        assert_eq!(title.agent_type.as_deref(), Some("system"));
        assert_eq!(title.session_id.as_deref(), Some(id.as_str()));
        assert_eq!(title.session_title.as_deref(), Some("登录报错排查"));
        assert_eq!(title.run_id.as_deref(), Some("r-1"));
        assert_eq!(title.project_id.as_deref(), Some(project_id.as_str()));
        assert_eq!(title.project_name.as_deref(), Some(project_name.as_str()));
        assert_eq!(title.requested_model, "test-model");
        assert_eq!(title.model, "test-model");
        assert_eq!(title.turn, None);
    }

    #[tokio::test]
    async fn auto_title_refreshes_after_later_user_correction_and_skips_without_new_user_turn() {
        let dir = TempDir::new("auto-title-refresh");
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("继续完成原任务"),
            end_turn_reply("好的，端口改成 9999"),
            end_turn_reply("「排查本地服务端口 9999」"),
        ]));
        let state = state_with(test_config(&dir), provider.clone(), ToolRegistry::new());
        let app = app_for(&state);
        let id = session::new_session_id();
        // Interrupted history (dangling assistant tool_use) so `POST /continue` is allowed;
        // the repair placeholder adds only a synthetic tool_result, never a real user turn.
        let dangling_tool_use: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_use", "id": "toolu_port_1", "name": "bash",
            "input": {"command": "ss -lntp"}
        }))
        .unwrap();
        session::save_session(
            &state.session_dir,
            &id,
            &[
                MessageParam::user("排查服务 http://127.0.0.1:8787/ 无法访问的问题"),
                MessageParam::assistant(MessageContentParam::Blocks(vec![dangling_tool_use])),
            ],
        )
        .unwrap();
        let now = session_meta::now_unix_ms();
        let meta = SessionMeta {
            id: id.clone(),
            title: "旧标题: 排查 8787".to_string(),
            custom_title: false,
            title_auto: true,
            title_user_messages: 1,
            cwd: state.cwd.to_string_lossy().into_owned(),
            created_at_ms: now,
            updated_at_ms: now,
            forked_from: None,
            project_id: state.projects.default_project_id(),
            last_context_tokens: None,
            engagement_mode: crate::engagement::EngagementMode::RedTeam,
            scope: None,
            model: None,
            commander: false,
        };
        session_meta::save(&state.session_dir, &meta).unwrap();

        // Continuation only adds the synthetic continue prompt (no new real user text):
        // the persisted count matches, so no title LLM request is made.
        let before = state.slot(&id).events.last_seq();
        let (st, body) = send(&app, post_empty(&format!("/api/sessions/{id}/continue"))).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let events = wait_for_done(&state, &id, before).await;
        assert!(events.iter().any(|e| e["type"] == "done" && e["ok"] == true), "{events:?}");
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(
            provider.seen().len(),
            1,
            "no new user turn must not trigger a title request"
        );
        let unchanged = session_meta::load(&state.session_dir, &id).unwrap();
        assert_eq!(unchanged.title, "旧标题: 排查 8787");
        assert_eq!(unchanged.title_user_messages, 1);

        // A later user correction raises the count and refreshes the title.
        let before = state.slot(&id).events.last_seq();
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "不对，端口应该是 9999，重新检查"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let events = wait_for_done(&state, &id, before).await;
        assert!(events.iter().any(|e| e["type"] == "done" && e["ok"] == true), "{events:?}");

        let updated = wait_until(
            || {
                session_meta::load(&state.session_dir, &id)
                    .is_some_and(|m| m.title == "排查本地服务端口 9999")
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(
            updated,
            "title did not refresh after later correction: {:?}",
            session_meta::load(&state.session_dir, &id)
        );
        let meta = session_meta::load(&state.session_dir, &id).unwrap();
        assert_eq!(meta.title, "排查本地服务端口 9999");
        assert!(!meta.custom_title);
        assert!(meta.title_auto);
        assert_eq!(meta.title_user_messages, 2);

        let seen = provider.seen();
        assert_eq!(
            seen.len(),
            3,
            "continuation + correction turn + refreshed title request: {seen:?}"
        );
        assert_eq!(seen[2].reasoning_effort.as_deref(), Some("none"));
        assert!(seen[2].tool_names.is_empty());
        let title_prompt = seen[2].messages.to_string();
        assert!(
            title_prompt.contains("9999"),
            "title prompt must include the latest correction: {title_prompt}"
        );
        assert!(
            title_prompt.contains("127.0.0.1:8787"),
            "title prompt should keep earlier context: {title_prompt}"
        );

        let has_event = wait_until(
            || {
                state.slot(&id).events.replay_since(0).iter().any(|e| {
                    e["type"] == "session_meta"
                        && e["session_id"] == id
                        && e["title"] == "排查本地服务端口 9999"
                })
            },
            Duration::from_secs(1),
        )
        .await;
        assert!(
            has_event,
            "expected refreshed session_meta event in {:?}",
            state.slot(&id).events.replay_since(0)
        );
    }

    #[tokio::test]
    async fn search_matches_title_and_body_but_never_base64() {
        let dir = TempDir::new("search");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);
        let sid = "search-s1";

        let fake_b64 = "QkFTRTY0RkFLRVNUUklOR19QTl9EWFla".repeat(12); // long base64-looking string
        let b64_chunk = &fake_b64[20..60];
        let image_block: ContentBlockParam = serde_json::from_value(json!({
            "type": "image",
            "source": {"type": "base64", "media_type": "image/png", "data": fake_b64}
        }))
        .unwrap();
        let messages = vec![
            MessageParam::user("排查线上数据库连接超时问题"),
            MessageParam::user(MessageContentParam::Blocks(vec![
                image_block,
                ContentBlockParam::from(format!("正文里有一个独特暗号 ZEBRA_SECRET_42，附件见图")),
            ])),
        ];
        session::save_session(&state.session_dir, sid, &messages).unwrap();

        // Rename title so search also hits meta.title.
        let (st, _) = send(
            &app,
            post_req(&format!("/api/sessions/{sid}/rename"), json!({"title": "数据库专项排查记录"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Empty q → empty results.
        let (st, body) = send(&app, get_req("/api/sessions/search?q=%20%20")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["results"], json!([]));

        // Case-insensitive body hit with context snippet.
        let (st, body) = send(&app, get_req("/api/sessions/search?q=zebra_secret_42")).await;
        assert_eq!(st, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{body}");
        assert_eq!(results[0]["id"], sid);
        assert_eq!(results[0]["title"], "数据库专项排查记录");
        assert!(results[0]["snippet"].as_str().unwrap().contains("ZEBRA_SECRET_42"));
        assert!(results[0]["snippet"].as_str().unwrap().contains("正文里"));
        assert!(results[0]["match_count"].as_u64().unwrap() >= 1);
        assert!(results[0]["updated_at"].as_u64().unwrap() > 1_500_000_000);

        // Search must NOT find or leak image base64.
        let (st, body) = send(&app, get_req(&format!("/api/sessions/search?q={b64_chunk}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["results"].as_array().unwrap().len(), 0, "base64 must never match: {body}");

        // Title hit works.
        let (st, body) = send(&app, get_req("/api/sessions/search?q=专项排查")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["results"].as_array().unwrap().len(), 1);
        assert_eq!(body["results"][0]["id"], sid);

        // Long before/after context produces snippet around first hit.
        let long_prefix = "前".repeat(100);
        let long_suffix = "后".repeat(100);
        let s2 = "search-s2";
        session::save_session(
            &state.session_dir,
            s2,
            &[MessageParam::user(format!("{long_prefix}独特关键词XYZ{long_suffix}"))],
        )
        .unwrap();
        let (_, body) = send(&app, get_req("/api/sessions/search?q=独特关键词xyz&limit=1")).await;
        assert_eq!(body["results"].as_array().unwrap().len(), 1);
        let snippet = body["results"][0]["snippet"].as_str().unwrap();
        assert!(snippet.contains("独特关键词XYZ"), "{snippet}");
        assert!(snippet.chars().count() < 110, "snippet should be trimmed to context: {}", snippet.chars().count());

        // limit validation: non-integer / zero / negative / out-of-range values -> 400 JSON
        // (previously silently fell back to 30); values above 100 clamp to 100.
        for bad in ["0", "-5", "abc", "1.5", "999999999999999999999999999"] {
            let uri = format!("/api/sessions/search?q=专项排查&limit={bad}");
            let (st, body) = send(&app, get_req(&uri)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(
                body["error"].as_str().is_some_and(|err| err.contains("limit")),
                "{uri}: {body}"
            );
        }
        let (st, body) = send(&app, get_req("/api/sessions/search?limit=0")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        let (st, body) = send(&app, get_req("/api/sessions/search?q=专项排查&limit=999")).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["results"].as_array().unwrap().len(), 1);
        let (st, body) = send(&app, get_req("/api/sessions/search?q=专项排查&limit=")).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["results"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn search_results_expose_commander_flag() {
        let dir = TempDir::new("search-commander");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);

        let save = |id: &str, title: &str, commander: bool, with_meta: bool| {
            session::save_session(
                &state.session_dir,
                id,
                &[MessageParam::user("shared needle COMMANDER_SEARCH_NEEDLE")],
            )
            .unwrap();
            if with_meta {
                let meta = SessionMeta::fresh(
                    id,
                    title,
                    dir.path().to_string_lossy().into_owned(),
                )
                .with_commander(commander);
                session_meta::save(&state.session_dir, &meta).unwrap();
            }
        };

        save("search-cmd", "指挥搜索", true, true);
        save("search-normal", "普通搜索", false, true);
        save("search-legacy", "legacy title", false, false);

        let (st, body) = send(
            &app,
            get_req("/api/sessions/search?q=COMMANDER_SEARCH_NEEDLE"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 3, "{body}");
        let flag = |id: &str| -> Option<bool> {
            results
                .iter()
                .find(|row| row["id"] == id)
                .and_then(|row| row["commander"].as_bool())
        };
        assert_eq!(flag("search-cmd"), Some(true), "{body}");
        assert_eq!(flag("search-normal"), Some(false), "{body}");
        assert_eq!(flag("search-legacy"), Some(false), "{body}");
    }

    #[tokio::test]
    async fn fork_copies_prefix_keeps_original_and_continues_in_new_session() {
        let dir = TempDir::new("fork");
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("分支里的新回答")]));
        let state = state_with(test_config(&dir), provider, ToolRegistry::new());
        let app = app_for(&state);
        let orig_id = "fork-orig";

        let orig_messages = vec![
            MessageParam::user("第一轮问题"),
            MessageParam::assistant("第一轮回答"),
            MessageParam::user("第二轮问题"),
            MessageParam::assistant("第二轮回答"),
        ];
        session::save_session(&state.session_dir, orig_id, &orig_messages).unwrap();

        // Out-of-range index → 400; missing source → 404; invalid id → 400.
        let (st, _) = send(
            &app,
            post_req(&format!("/api/sessions/{orig_id}/fork"), json!({"message_index": 5})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = send(
            &app,
            post_req("/api/sessions/no-such-session/fork", json!({"message_index": 0})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, post_req("/api/sessions/a%20b/fork", json!({"message_index": 1}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Fork at message_index = 2 without include_message → copies messages[0..2].
        let (st, fork_res) = send(
            &app,
            post_req(&format!("/api/sessions/{orig_id}/fork"), json!({"message_index": 2})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{fork_res}");
        assert_eq!(fork_res["copied_messages"], 2);
        assert_eq!(fork_res["title"], "第一轮问题 (分支)");
        let new_id = fork_res["session_id"].as_str().unwrap().to_string();
        assert_ne!(new_id, orig_id);

        // Original unchanged.
        let orig_after = session::load_session(&state.session_dir, orig_id).unwrap();
        assert_eq!(orig_after, orig_messages);
        // index.json was NOT modified to point to new_id.
        assert_ne!(
            session::latest_session_for_cwd(&state.session_dir, &state.cwd).as_deref(),
            Some(new_id.as_str())
        );

        let fork_msgs = session::load_session(&state.session_dir, &new_id).unwrap();
        assert_eq!(fork_msgs, orig_messages[..2]);

        let fork_meta = session_meta::load(&state.session_dir, &new_id).unwrap();
        assert_eq!(fork_meta.forked_from.as_deref(), Some(orig_id));
        assert!(!fork_meta.custom_title);
        assert!(fork_meta.title_auto);
        assert_eq!(
            fork_meta.title_user_messages, 1,
            "forked prefix already has one real user message"
        );

        // include_message = true with custom title.
        let (st, fork_res2) = send(
            &app,
            post_req(
                &format!("/api/sessions/{orig_id}/fork"),
                json!({"message_index": 1, "include_message": true, "title": "  指定分支标题  "}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fork_res2["copied_messages"], 2);
        assert_eq!(fork_res2["title"], "指定分支标题");
        let new_id2 = fork_res2["session_id"].as_str().unwrap().to_string();
        let meta2 = session_meta::load(&state.session_dir, &new_id2).unwrap();
        assert!(meta2.custom_title);
        assert_eq!(meta2.title, "指定分支标题");

        // message_index = 0 with include_message = false → 0 copied messages, still listed.
        let (st, fork_res0) = send(
            &app,
            post_req(&format!("/api/sessions/{orig_id}/fork"), json!({"message_index": 0})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fork_res0["copied_messages"], 0);
        let new_id0 = fork_res0["session_id"].as_str().unwrap().to_string();

        // List includes forked sessions (scanning *.jsonl).
        let (st, list) = send(&app, get_req("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK);
        let ids: Vec<&str> = list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert!(ids.contains(&orig_id) && ids.contains(&new_id.as_str()) && ids.contains(&new_id2.as_str()));
        assert!(ids.contains(&new_id0.as_str()), "zero-message fork appears in list: {ids:?}");

        // GET messages aligns with fork index on the fork session itself.
        let (_, detail) = send(&app, get_req(&format!("/api/sessions/{new_id}"))).await;
        assert_eq!(detail["messages"].as_array().unwrap().len(), 2);
        assert_eq!(detail["title"], "第一轮问题 (分支)");

        // New fork session can POST /messages to continue running.
        let before = state.slot(&new_id).events.last_seq();
        let (st, post_res) = send(
            &app,
            post_req(&format!("/api/sessions/{new_id}/messages"), json!({"content": "第三轮在分支继续"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(post_res["accepted"], "started");
        wait_for_done(&state, &new_id, before).await;
        let continued = session::load_session(&state.session_dir, &new_id).unwrap();
        assert_eq!(continued.len(), 4, "2 copied + new user + new assistant");
        // Original still untouched after fork session ran.
        assert_eq!(session::load_session(&state.session_dir, orig_id).unwrap(), orig_messages);
    }

    #[tokio::test]
    async fn interrupted_flag_and_continue_repairs_dangling_tool_use_and_resumes() {
        let dir = TempDir::new("interrupted");
        let provider = Arc::new(ScriptedProvider::new(vec![end_turn_reply("已补全并继续完成")]));
        let state = state_with(test_config(&dir), provider.clone(), ToolRegistry::new());
        let app = app_for(&state);

        // Missing transcript → 404 on continue.
        let (st, _) = send(&app, post_empty("/api/sessions/missing-sess/continue")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = send(&app, post_empty("/api/sessions/bad%20id/continue")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 1) Normal assistant end_turn → interrupted: false.
        let ok_id = "sess-normal";
        session::save_session(
            &state.session_dir,
            ok_id,
            &[MessageParam::user("你好"), MessageParam::assistant("你好呀")],
        )
        .unwrap();
        let (_, detail) = send(&app, get_req(&format!("/api/sessions/{ok_id}"))).await;
        assert_eq!(detail["interrupted"], false, "{detail}");
        assert!(detail["interrupted_reason"].is_null());
        assert!(detail["compact_threshold"].is_u64());
        assert!(detail["context_tokens"].is_u64());
        // Idle + not interrupted -> continue is rejected with 409 and starts no run.
        let (st, body) = send(&app, post_empty(&format!("/api/sessions/{ok_id}/continue"))).await;
        assert_eq!(st, StatusCode::CONFLICT, "{body}");
        assert!(
            body["error"].as_str().is_some_and(|err| err.contains("not interrupted")),
            "{body}"
        );
        assert!(
            !state.slot(ok_id).events.replay_since(0).iter().any(|e| e["type"] == "run_start"),
            "rejected continue must not start a run"
        );

        // 2) Trailing user message → interrupted: true.
        let user_id = "sess-trailing-user";
        session::save_session(
            &state.session_dir,
            user_id,
            &[
                MessageParam::user("第一个问题"),
                MessageParam::assistant("第一个回答"),
                MessageParam::user("还没回复的新问题"),
            ],
        )
        .unwrap();
        let (_, detail) = send(&app, get_req(&format!("/api/sessions/{user_id}"))).await;
        assert_eq!(detail["interrupted"], true, "{detail}");
        assert!(detail["interrupted_reason"].is_string());

        // 3) Dangling tool_use → interrupted: true; after continue history repaired + loop runs.
        let dangling_id = "sess-dangling";
        let tu: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_use", "id": "toolu_dangling_1", "name": "file_read", "input": {"path": "a.txt"}
        }))
        .unwrap();
        session::save_session(
            &state.session_dir,
            dangling_id,
            &[
                MessageParam::user("读取 a.txt"),
                MessageParam::assistant(MessageContentParam::Blocks(vec![tu])),
            ],
        )
        .unwrap();
        let (_, detail) = send(&app, get_req(&format!("/api/sessions/{dangling_id}"))).await;
        assert_eq!(detail["interrupted"], true, "{detail}");

        let before = state.slot(dangling_id).events.last_seq();
        let (st, cont_res) = send(&app, post_empty(&format!("/api/sessions/{dangling_id}/continue"))).await;
        assert_eq!(st, StatusCode::OK, "{cont_res}");
        assert_eq!(cont_res["ok"], true);
        assert_eq!(cont_res["session_id"], dangling_id);

        let events = wait_for_done(&state, dangling_id, before).await;
        assert!(events.iter().any(|e| e["type"] == "done" && e["ok"] == true), "{events:?}");

        // History now has tool_result for toolu_dangling_1 immediately after the assistant tool_use.
        let history = session::load_session(&state.session_dir, dangling_id).unwrap();
        assert!(history_tool_result_ids(&history).contains("toolu_dangling_1"), "{history:?}");
        let assistant_pos = history.iter().position(|m| m.kind() == "assistant" && m.content().is_some_and(|c| serde_json::to_string(&*c).unwrap().contains("tool_use"))).unwrap();
        assert_eq!(history[assistant_pos + 1].kind(), "user");
        assert!(session_meta::content_has_tool_result(history[assistant_pos + 1].content().unwrap().as_ref()));
        let blocks_json = serde_json::to_value(history[assistant_pos + 1].content().unwrap().as_ref()).unwrap();
        let tr = blocks_json.as_array().unwrap().iter().find(|b| b["type"] == "tool_result").unwrap();
        assert_eq!(tr["tool_use_id"], "toolu_dangling_1");
        assert_eq!(tr["is_error"], true);
        assert_eq!(tr["content"], session_meta::INTERRUPTED_TOOL_RESULT_TEXT);

        // Loop actually sent a request containing tool_result and got a reply.
        assert!(!provider.seen().is_empty());
        let seen_json = serde_json::to_string(&provider.seen()[0].messages).unwrap();
        assert!(seen_json.contains("tool_result") && seen_json.contains("toolu_dangling_1"), "{seen_json}");
        assert_eq!(history.last().unwrap().kind(), "assistant");

        // After completion session is no longer interrupted; done carries context_tokens.
        let (_, detail) = send(&app, get_req(&format!("/api/sessions/{dangling_id}"))).await;
        assert_eq!(detail["interrupted"], false, "{detail}");
        let done = events.iter().find(|e| e["type"] == "done").unwrap();
        assert!(done.get("context_tokens").is_some(), "done has context_tokens: {done}");
        assert!(done["compact_threshold"].is_u64(), "done has compact_threshold: {done}");
        assert!(detail["context_tokens"].is_u64(), "GET has context_tokens: {detail}");
        assert_eq!(detail["context_tokens"], done["context_tokens"]);
    }

    /// Provider wrapper that blocks the first request until released (deterministic busy runs).
    struct GatedProvider {
        inner: ScriptedProvider,
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        block_on_call: usize,
    }

    impl GatedProvider {
        fn new(replies: Vec<ScriptedReply>, block_on_call: usize) -> Self {
            Self {
                inner: ScriptedProvider::new(replies),
                started: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Notify::new()),
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                block_on_call,
            }
        }
    }

    #[async_trait::async_trait]
    impl LlmProvider for GatedProvider {
        async fn stream_turn<'a>(
            &'a self,
            req: LlmTurnRequest<'a>,
            on_text: TextCallback<'a>,
            on_thinking: ThinkingCallback<'a>,
        ) -> Result<LlmTurnResponse, LlmError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == self.block_on_call {
                self.started.notify_one();
                self.release.notified().await;
            }
            self.inner.stream_turn(req, on_text, on_thinking).await
        }
    }

    fn write_test_image(session_id: &str, id: &str) -> (PathBuf, Vec<u8>) {
        let dir = session_meta::attachments_root_dir().join(session_id);
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = b"\x89PNG\r\n\x1a\nTEST-IMAGE-BYTES-FOR-WEB".to_vec();
        std::fs::write(dir.join(id), &bytes).unwrap();
        std::fs::write(
            dir.join(format!("{id}.json")),
            json!({"id": id, "filename": "shot.png", "media_type": "image/png", "kind": "image", "size": bytes.len()}).to_string(),
        )
        .unwrap();
        (dir, bytes)
    }

    #[tokio::test]
    async fn attachments_idle_and_queued_deliver_image_blocks_with_client_id_echo() {
        let dir = TempDir::new("att-msg");
        let _oxsy_home_lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let prev_home = std::env::var_os("OXSY_HOME");
        unsafe { std::env::set_var("OXSY_HOME", dir.path()) };
        struct HomeRestore(Option<std::ffi::OsString>);
        impl Drop for HomeRestore {
            fn drop(&mut self) {
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("OXSY_HOME", v),
                        None => std::env::remove_var("OXSY_HOME"),
                    }
                }
            }
        }
        let _restore_home = HomeRestore(prev_home);
        let provider = Arc::new(ScriptedProvider::new(vec![
            end_turn_reply("看到了图片"),
            end_turn_reply("看到了第二张"),
            end_turn_reply("第三种"),
        ]));
        let state = state_with(test_config(&dir), provider.clone(), ToolRegistry::new());
        let app = app_for(&state);
        let id = create_session(&app).await;
        let (att_dir, img_bytes) = write_test_image(&id, "att-img-1");

        // Bad attachment ids → 400; missing file → 400; empty content without attachments → 400.
        for bad in ["../etc/passwd", "a.b", "a/b", "a\\b"] {
            let (st, body) = send(
                &app,
                post_req(
                    &format!("/api/sessions/{id}/messages"),
                    json!({"content": "hi", "attachments": [{"id": bad}]}),
                ),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {body}");
            assert_eq!(body["error"], "invalid attachment id");
        }
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "hi", "attachments": [{"id": "does-not-exist"}]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "attachment not found: does-not-exist");
        let (st, _) = send(
            &app,
            post_req(&format!("/api/sessions/{id}/messages"), json!({"content": "  "})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Idle + attachment + empty text → allowed, starts immediately, image first, text last.
        let before = state.slot(&id).events.last_seq();
        let (st, res) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/messages"),
                json!({
                    "content": "",
                    "client_id": "rich-1",
                    "attachments": [{"id": "att-img-1", "path": "/untrusted/ignore.png"}]
                }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{res}");
        assert_eq!(res["accepted"], "started");
        let events = wait_for_done(&state, &id, before).await;
        let run_start = events.iter().find(|e| e["type"] == "run_start").unwrap();
        assert_eq!(run_start["trigger"], "user");
        assert_eq!(run_start["client_id"], "rich-1");

        let seen = provider.seen();
        assert_eq!(seen.len(), 1);
        let msgs = seen[0].messages.as_array().unwrap();
        let last_msg = &msgs[msgs.len() - 1];
        assert_eq!(last_msg["role"], "user");
        let blocks = last_msg["content"].as_array().unwrap();
        assert_eq!(blocks[0]["type"], "image", "image block first: {last_msg}");
        assert_eq!(
            blocks[0]["source"]["data"].as_str().unwrap(),
            crate::traffic::base64_encode(&img_bytes)
        );
        assert_eq!(blocks.last().unwrap()["type"], "text");
        assert!(
            blocks
                .iter()
                .any(|block| block["type"] == "text" && block["text"] == "请查看附件"),
            "rich user message must carry the text block: {last_msg}"
        );

        // Busy + attachment → queued into pending_rich; after current run ends starts a new
        // run with trigger "user" (queue mode) or "interrupt" (interrupt mode) + client_id.
        let gated = Arc::new(GatedProvider::new(
            vec![
                end_turn_reply("busy first done"),
                end_turn_reply("second rich done"),
                end_turn_reply("third rich done"),
            ],
            0,
        ));
        let gated_llm: Arc<dyn LlmProvider> = gated.clone();
        let state2 = state_with(test_config(&dir), gated_llm, ToolRegistry::new());
        let app2 = app_for(&state2);
        let sid2 = create_session(&app2).await;
        let (att_dir2, _) = write_test_image(&sid2, "att-img-2");

        let seq0 = state2.slot(&sid2).events.last_seq();
        let (st, r1) = send(
            &app2,
            post_req(
                &format!("/api/sessions/{sid2}/messages"),
                json!({"content": "start busy", "client_id": "plain-1"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r1["accepted"], "started");
        tokio::time::timeout(Duration::from_secs(5), gated.started.notified())
            .await
            .expect("first call never started");

        // Queue one rich message (mode queue) and one rich message (mode interrupt).
        let (st, q1) = send(
            &app2,
            post_req(
                &format!("/api/sessions/{sid2}/messages"),
                json!({"content": "看排队图", "mode": "queue", "client_id": "rq-1", "attachments": [{"id": "att-img-2"}]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(q1["accepted"], "queued");
        let (st, q2) = send(
            &app2,
            post_req(
                &format!("/api/sessions/{sid2}/messages"),
                json!({"content": "看打断图", "mode": "interrupt", "client_id": "ri-2", "attachments": [{"id": "att-img-2"}]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(q2["accepted"], "queued");

        gated.release.notify_waiters();

        // Wait until 3 runs complete (initial + 2 rich follow-ups) and slot goes idle.
        let all_done = wait_until(
            || {
                let log = state2.slot(&sid2).events.replay_since(seq0);
                log.iter().filter(|e| e["type"] == "done").count() >= 3
                    && !state2.slot(&sid2).is_busy()
            },
            Duration::from_secs(5),
        )
        .await;
        let log = state2.slot(&sid2).events.replay_since(seq0);
        assert!(all_done, "expected 3 completed runs: {log:?}");

        let run_starts: Vec<&Value> = log.iter().filter(|e| e["type"] == "run_start").collect();
        assert_eq!(run_starts.len(), 3, "{run_starts:?}");
        assert_eq!(run_starts[0]["client_id"], "plain-1");
        assert_eq!(run_starts[1]["client_id"], "rq-1");
        assert_eq!(run_starts[1]["trigger"], "user");
        assert_eq!(run_starts[2]["client_id"], "ri-2");
        assert_eq!(run_starts[2]["trigger"], "interrupt");

        // Rich messages actually reached provider as image+text user content.
        let seen2 = gated.inner.seen();
        let req_texts: Vec<String> = seen2.iter().map(|r| r.messages.to_string()).collect();
        assert!(req_texts.iter().any(|s| s.contains("看排队图") && s.contains("image")));
        assert!(req_texts.iter().any(|s| s.contains("看打断图") && s.contains("image")));

        let _ = std::fs::remove_dir_all(&att_dir);
        let _ = std::fs::remove_dir_all(&att_dir2);
    }

    #[tokio::test]
    async fn non_image_attachment_renders_path_note_in_text_block() {
        let dir = TempDir::new("att-file");
        let _oxsy_home_lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
        let prev_home = std::env::var_os("OXSY_HOME");
        unsafe { std::env::set_var("OXSY_HOME", dir.path()) };
        struct HomeRestore(Option<std::ffi::OsString>);
        impl Drop for HomeRestore {
            fn drop(&mut self) {
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("OXSY_HOME", v),
                        None => std::env::remove_var("OXSY_HOME"),
                    }
                }
            }
        }
        let _restore_home = HomeRestore(prev_home);
        let root = session_meta::attachments_root_dir();
        let sid = format!("att-file-{}", uuid::Uuid::new_v4());
        let dir = root.join(&sid);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("doc1"), b"%PDF-1.4 fake").unwrap();
        std::fs::write(
            dir.join("doc1.json"),
            json!({"id":"doc1","filename":"报告.pdf","media_type":"application/pdf","kind":"file","size":12}).to_string(),
        )
        .unwrap();

        let msg = session_meta::build_user_message_with_attachments(
            &root,
            &sid,
            "分析一下这个文档",
            &[session_meta::AttachmentInput {
                id: "doc1".into(),
                filename: None,
                media_type: None,
                kind: None,
            }],
        )
        .unwrap();
        let val = serde_json::to_value(&msg).unwrap();
        let text = val["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("分析一下这个文档"));
        assert!(text.contains("[附件] 报告.pdf"));
        assert!(text.contains("可用 file_read 工具读取"));

        // Context tokens estimation on non-run messages (no slot ctx needed).
        let mut ctx = AgentContext::from_config(
            &test_config(&TempDir::new("ctx-cfg")),
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
        );
        ctx.messages = vec![msg];
        assert!(crate::context::estimate_tokens(&ctx.messages) > 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manual_rename_during_pending_auto_title_wins_and_publishes_no_auto_title() {
        let dir = TempDir::new("rename-title-race");
        // Call 0: conversation reply. Call 1: blocked background auto-title LLM call.
        let provider = Arc::new(GatedProvider::new(
            vec![
                end_turn_reply("first answer"),
                end_turn_reply("自动标题"),
                end_turn_reply("unused"),
            ],
            1,
        ));
        let provider_llm: Arc<dyn LlmProvider> = provider.clone();
        let state = state_with(test_config(&dir), provider_llm, ToolRegistry::new());
        let app = app_for(&state);
        let id = create_session(&app).await;
        let before = state.slot(&id).events.last_seq();

        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/messages"),
                json!({"content": "请帮我排查登录报错"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        wait_for_done(&state, &id, before).await;

        // Auto-title debounces 600ms then blocks inside its LLM call.
        tokio::time::timeout(Duration::from_secs(5), provider.started.notified())
            .await
            .expect("background title call never started");

        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{id}/rename"),
                json!({"title": "我的手动标题"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["title"], "我的手动标题");

        provider.release.notify_one();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let meta = session_meta::load(&state.session_dir, &id).unwrap();
        assert_eq!(meta.title, "我的手动标题", "manual rename must never be overwritten");
        assert!(meta.custom_title);
        assert!(
            !state
                .slot(&id)
                .events
                .replay_since(before)
                .iter()
                .any(|e| e["type"] == "session_meta" && e["title"] == "自动标题"),
            "auto title must not publish over manual title"
        );

        // Removing the auto-title provider branch: no further title changes on GET/list.
        let (st, detail) = send(&app, get_req(&format!("/api/sessions/{id}"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(detail["title"], "我的手动标题");
    }

    #[tokio::test]
    async fn search_and_list_ignore_system_reminders_and_synthetic_user_messages() {
        let dir = TempDir::new("search-reminder-filter");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);
        let sid = "search-filter-s1";
        let messages = vec![
            MessageParam::user(
                "<system-reminder>\nRepeated identical tool call detected: REMINDER_SECRET\n</system-reminder>",
            ),
            MessageParam::user(
                "<task-notification>\n<task-id>TASK_SECRET</task-id>\n</task-notification>",
            ),
            MessageParam::user("<subagent-message>SUBAGENT_SECRET</subagent-message>"),
            MessageParam::user(session_meta::CONTINUE_PROMPT),
            MessageParam::user("Real user question with REAL_SECRET token"),
            MessageParam::assistant("assistant answer"),
        ];
        session::save_session(&state.session_dir, sid, &messages).unwrap();

        for needle in ["REMINDER_SECRET", "TASK_SECRET", "SUBAGENT_SECRET"] {
            let (st, body) =
                send(&app, get_req(&format!("/api/sessions/search?q={needle}"))).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(
                body["results"].as_array().unwrap().len(),
                0,
                "{needle} must not match: {body}"
            );
        }
        // `请继续完成` (URL-encoded) is the synthetic continue prompt.
        let (st, body) = send(
            &app,
            get_req("/api/sessions/search?q=%E8%AF%B7%E7%BB%A7%E7%BB%AD%E5%AE%8C%E6%88%90"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body["results"].as_array().unwrap().len(),
            0,
            "continue prompt must not be searchable user content: {body}"
        );

        let (st, body) = send(&app, get_req("/api/sessions/search?q=REAL_SECRET")).await;
        assert_eq!(st, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{body}");
        let title = results[0]["title"].as_str().unwrap();
        assert!(title.contains("Real user question"), "{title}");
        assert!(!title.contains("system-reminder"), "{title}");
        assert!(
            results[0]["snippet"].as_str().unwrap().contains("REAL_SECRET"),
            "{}",
            results[0]
        );

        // Session listing derives the fallback title from real user text, not the reminder.
        let (st, list) = send(&app, get_req("/api/sessions")).await;
        assert_eq!(st, StatusCode::OK);
        let row = list["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == sid)
            .expect("session listed");
        let title = row["title"].as_str().unwrap();
        assert!(title.contains("Real user question"), "{title}");
        assert!(!title.contains("system-reminder"), "{title}");
    }

    #[tokio::test]
    async fn rename_missing_session_returns_404_and_allows_meta_only_and_transcript_only() {
        let dir = TempDir::new("rename-existence");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);

        let (st, body) = send(
            &app,
            post_req("/api/sessions/no-such-session/rename", json!({"title": "新标题"})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "session not found");
        assert!(!session_meta::meta_path(&state.session_dir, "no-such-session").exists());
        assert!(!session::transcript_path(&state.session_dir, "no-such-session").unwrap().exists());

        // Meta-only session (created without any message) can be renamed.
        let meta_only = create_session(&app).await;
        let (st, body) = send(
            &app,
            post_req(&format!("/api/sessions/{meta_only}/rename"), json!({"title": "元数据会话"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let meta = session_meta::load(&state.session_dir, &meta_only).unwrap();
        assert_eq!(meta.title, "元数据会话");
        assert!(meta.custom_title);

        // Transcript-only session (legacy, no meta file) can be renamed and gains meta.
        let transcript_only = "legacy-transcript-only";
        session::save_session(
            &state.session_dir,
            transcript_only,
            &[MessageParam::user("hello")],
        )
        .unwrap();
        assert!(!session_meta::meta_path(&state.session_dir, transcript_only).exists());
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{transcript_only}/rename"),
                json!({"title": "旧会话"}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let meta = session_meta::load(&state.session_dir, transcript_only).unwrap();
        assert_eq!(meta.title, "旧会话");
        assert!(meta.custom_title);
    }

    #[tokio::test]
    async fn fork_blank_title_is_treated_as_not_provided() {
        let dir = TempDir::new("fork-blank-title");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);
        let orig = "fork-blank-orig";
        session::save_session(
            &state.session_dir,
            orig,
            &[MessageParam::user("第一轮问题"), MessageParam::assistant("回答")],
        )
        .unwrap();

        for blank in [json!(""), json!("   "), json!("\t\n")] {
            let (st, body) = send(
                &app,
                post_req(
                    &format!("/api/sessions/{orig}/fork"),
                    json!({"message_index": 1, "title": blank}),
                ),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{blank}: {body}");
            assert_eq!(body["title"], "第一轮问题 (分支)", "{blank}");
            let new_id = body["session_id"].as_str().unwrap();
            let meta = session_meta::load(&state.session_dir, new_id).unwrap();
            assert!(!meta.custom_title, "blank title must not lock custom_title: {blank}");
        }

        // A non-blank title still locks custom_title (trimmed).
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{orig}/fork"),
                json!({"message_index": 1, "title": "  指定标题  "}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["title"], "指定标题");
        let new_id = body["session_id"].as_str().unwrap();
        let meta = session_meta::load(&state.session_dir, new_id).unwrap();
        assert!(meta.custom_title);
        assert_eq!(meta.title, "指定标题");
    }

    #[tokio::test]
    async fn search_respects_session_id_filter() {
        let dir = TempDir::new("search-session-filter");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);
        let default_id = state.projects.default_project_id().unwrap();
        for (id, time) in [("search-sess-a", 2_000u64), ("search-sess-b", 1_000u64)] {
            session::save_session(
                &state.session_dir,
                id,
                &[MessageParam::user(format!("needle_session_filter in {id}"))],
            )
            .unwrap();
            let mut meta = session_meta::SessionMeta::fresh(
                id,
                format!("title {id}"),
                dir.path().to_string_lossy().into_owned(),
            )
            .with_project_id(Some(default_id.clone()));
            meta.updated_at_ms = time;
            session_meta::save(&state.session_dir, &meta).unwrap();
        }

        let (st, body) = send(
            &app,
            get_req("/api/sessions/search?q=needle_session_filter"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["results"].as_array().unwrap().len(), 2, "{body}");

        for sid in ["search-sess-a", "search-sess-b"] {
            let (st, body) = send(
                &app,
                get_req(&format!(
                    "/api/sessions/search?q=needle_session_filter&session_id={sid}"
                )),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
            let results = body["results"].as_array().unwrap();
            assert_eq!(results.len(), 1, "session_id filter must narrow results: {body}");
            assert_eq!(results[0]["id"], sid);
        }

        let (st, body) = send(
            &app,
            get_req("/api/sessions/search?q=needle_session_filter&session_id=missing-session"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["results"], json!([]));
    }

    #[tokio::test]
    async fn search_finds_old_project_session_beyond_200_candidates_and_meta_only_titles() {
        let dir = TempDir::new("search-truncation");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);

        let old_project = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Old Project".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: None,
            })
            .unwrap();
        let old_id = "zz-old-project-session";
        session::save_session(
            &state.session_dir,
            old_id,
            &[MessageParam::user("needle in old project session")],
        )
        .unwrap();
        let mut old_meta = session_meta::SessionMeta::fresh(
            old_id,
            "旧项目会话",
            dir.path().to_string_lossy().into_owned(),
        )
        .with_project_id(Some(old_project.id.clone()));
        old_meta.updated_at_ms = 1_000;
        session_meta::save(&state.session_dir, &old_meta).unwrap();

        // 205 newer transcript-only sessions under the default project.
        let default_id = state.projects.default_project_id().unwrap();
        for i in 0..205 {
            let id = format!("bulk-{i:03}");
            session::save_session(
                &state.session_dir,
                &id,
                &[MessageParam::user(format!("needle bulk session {i}"))],
            )
            .unwrap();
        }

        // Project filter is applied before any truncation: the old project session is found
        // even though 205 newer sessions exist.
        let (st, body) = send(
            &app,
            get_req(&format!(
                "/api/sessions/search?q=needle&project_id={}&limit=10",
                old_project.id
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "old project session must survive: {body}");
        assert_eq!(results[0]["id"], old_id);
        assert_eq!(results[0]["title"], "旧项目会话");
        assert_eq!(results[0]["project_id"], old_project.id);
        assert_eq!(results[0]["project_name"], "Old Project");
        assert!(results[0]["snippet"].as_str().unwrap().contains("needle"));

        // Default-project filter excludes the old-project session but still fills the limit,
        // ordered newest-first by `updated_at`.
        let (st, body) = send(
            &app,
            get_req(&format!(
                "/api/sessions/search?q=needle&project_id={default_id}&limit=100"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 100, "limit filled from default project candidates");
        assert!(
            results
                .iter()
                .all(|row| row["project_id"] == default_id.as_str() && row["id"] != old_id),
            "{body}"
        );
        assert!(
            results.windows(2).all(|pair| {
                pair[0]["updated_at"].as_u64() >= pair[1]["updated_at"].as_u64()
            }),
            "sorted newest-first"
        );

        // Meta-only session (no transcript) is searchable by its title.
        let meta_only_id = "meta-only-title";
        session_meta::save(
            &state.session_dir,
            &session_meta::SessionMeta::fresh(
                meta_only_id,
                "孤立的独特标题 MetaOnlyTitle",
                dir.path().to_string_lossy().into_owned(),
            )
            .with_project_id(Some(old_project.id.clone())),
        )
        .unwrap();
        let (st, body) = send(&app, get_req("/api/sessions/search?q=MetaOnlyTitle")).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{body}");
        assert_eq!(results[0]["id"], meta_only_id);
        assert_eq!(results[0]["title"], "孤立的独特标题 MetaOnlyTitle");
        assert_eq!(results[0]["project_id"], old_project.id);
        assert_eq!(results[0]["project_name"], "Old Project");
        assert!(results[0]["snippet"].as_str().unwrap().contains("MetaOnlyTitle"));

        // Meta-only sessions respect the project filter (and default-project fallback).
        let (st, body) = send(
            &app,
            get_req(&format!(
                "/api/sessions/search?q=MetaOnlyTitle&project_id={default_id}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["results"], json!([]));

        let default_meta_id = "meta-only-default";
        session_meta::save(
            &state.session_dir,
            &session_meta::SessionMeta::fresh(
                default_meta_id,
                "默认项目里的 MetaOnlyDefault",
                dir.path().to_string_lossy().into_owned(),
            ),
        )
        .unwrap();
        let (st, body) = send(
            &app,
            get_req(&format!(
                "/api/sessions/search?q=MetaOnlyDefault&project_id={default_id}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{body}");
        assert_eq!(results[0]["id"], default_meta_id);
        assert_eq!(results[0]["project_id"], default_id);
        assert_eq!(results[0]["project_name"], "默认项目");
    }

    #[tokio::test]
    async fn fork_repairs_dangling_tool_use_validates_title_and_rejects_deleted_session() {
        let dir = TempDir::new("fork-repair");
        let state = state_with(
            test_config(&dir),
            Arc::new(ScriptedProvider::new(vec![])),
            ToolRegistry::new(),
        );
        let app = app_for(&state);
        let orig_id = "fork-dangling-orig";
        let tool_use: ContentBlockParam = serde_json::from_value(json!({
            "type": "tool_use", "id": "toolu_fork_1", "name": "file_read",
            "input": {"path": "a.txt"}
        }))
        .unwrap();
        session::save_session(
            &state.session_dir,
            orig_id,
            &[
                MessageParam::user("读取 a.txt"),
                MessageParam::assistant(MessageContentParam::Blocks(vec![tool_use])),
            ],
        )
        .unwrap();

        // Fork including the assistant tool_use message must repair the dangling tool_use
        // with an is_error placeholder tool_result in the new branch.
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{orig_id}/fork"),
                json!({"message_index": 2, "include_message": true}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["copied_messages"], 3, "{body}");
        let forked_id = body["session_id"].as_str().unwrap().to_string();
        let fork_messages = session::load_session(&state.session_dir, &forked_id).unwrap();
        assert_eq!(fork_messages.len(), 3, "{fork_messages:?}");
        assert_eq!(fork_messages[2].kind(), "user");
        let result_ids = history_tool_result_ids(&fork_messages);
        assert!(result_ids.contains("toolu_fork_1"), "{fork_messages:?}");
        let blocks = serde_json::to_value(fork_messages[2].content().unwrap().as_ref()).unwrap();
        let tool_result = blocks
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["type"] == "tool_result")
            .expect("placeholder tool_result");
        assert_eq!(tool_result["tool_use_id"], "toolu_fork_1");
        assert_eq!(tool_result["is_error"], true);
        assert_eq!(tool_result["content"], session_meta::INTERRUPTED_TOOL_RESULT_TEXT);

        // Custom fork title follows rename limits: 200 chars accepted (not truncated to 80),
        // 201 chars rejected with 400 instead of being silently truncated.
        let title_200 = "长".repeat(session_meta::MAX_RENAME_CHARS);
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{orig_id}/fork"),
                json!({"message_index": 1, "title": title_200}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["title"], title_200);
        let title_201 = "长".repeat(session_meta::MAX_RENAME_CHARS + 1);
        let (st, body) = send(
            &app,
            post_req(
                &format!("/api/sessions/{orig_id}/fork"),
                json!({"message_index": 1, "title": title_201}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

        // A tombstoned (deleting) session is rejected with 404 even though files still exist.
        let del_id = "fork-tombstone-sess";
        session::save_session(
            &state.session_dir,
            del_id,
            &[MessageParam::user("hi"), MessageParam::assistant("ok")],
        )
        .unwrap();
        let tombstone = Arc::new(crate::web::SessionSlot::new());
        tombstone.deleted.store(true, Ordering::SeqCst);
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(del_id.to_string(), Arc::clone(&tombstone));
        let (st, body) = send(
            &app,
            post_req(&format!("/api/sessions/{del_id}/fork"), json!({"message_index": 1})),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(del_id);

        // Concurrent delete + fork serialized delete-first via the operation lock: delete
        // removes the transcript, then fork observes 404 and creates nothing.
        let op_lock = session_operation_lock(&state.session_dir, orig_id);
        let guard = op_lock.lock().await;
        let app_del = app.clone();
        let del_uri = format!("/api/sessions/{orig_id}");
        let delete_task = tokio::spawn(async move {
            let req = Request::builder()
                .method("DELETE")
                .uri(del_uri)
                .body(Body::empty())
                .unwrap();
            send(&app_del, req).await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let app_fork = app.clone();
        let orig_fork = orig_id.to_string();
        let fork_task = tokio::spawn(async move {
            send(
                &app_fork,
                post_req(
                    &format!("/api/sessions/{orig_fork}/fork"),
                    json!({"message_index": 1}),
                ),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(guard);
        let (del_status, del_body) = delete_task.await.unwrap();
        assert_eq!(del_status, StatusCode::OK, "{del_body}");
        let (fork_status, fork_body) = fork_task.await.unwrap();
        assert_eq!(fork_status, StatusCode::NOT_FOUND, "{fork_body}");
        assert!(
            session::transcript_path(&state.session_dir, orig_id)
                .map(|path| !path.exists())
                .unwrap_or(true),
            "deleted transcript must stay deleted after rejected fork"
        );
    }
}
