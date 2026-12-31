//! `GET /api/sessions/{id}/blackboard` — read the session-wide shared blackboard.
//!
//! The board is written by the `blackboard` tool (main agent and all subagents of the
//! session) and persisted at `<session_dir>/<session_id>.blackboard.json`. This endpoint is
//! read-only and always returns the whole board shape:
//!
//! ```json
//! { "ok": true, "version": 3, "updated_at_ms": 123456, "entries": [ ... ] }
//! ```
//!
//! * Unknown sessions (no board file yet) return an empty board with `version: 0` and HTTP
//!   200 — the blackboard is independent of the transcript/meta files.
//! * `?key=<entry-key>` returns the same shape filtered to that single entry (HTTP 404 when
//!   the key is not on the board).
//! * Invalid session ids return HTTP 400.

use super::WebState;
use super::api::{json_error, validate_session_project_scope};
use crate::blackboard;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

/// Build the router for the session blackboard endpoint (mounted under `/api`).
pub fn router() -> Router<Arc<WebState>> {
    Router::new().route("/api/sessions/{id}/blackboard", get(get_blackboard))
}

#[derive(Debug, Deserialize, Default)]
struct BlackboardQuery {
    /// Optional single-entry filter.
    key: Option<String>,
    /// Optional project ownership scope (403 when the session belongs to another project).
    project_id: Option<String>,
}

async fn get_blackboard(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    Query(query): Query<BlackboardQuery>,
) -> Response {
    if blackboard::blackboard_path(&state.session_dir, &id).is_none() {
        return json_error(StatusCode::BAD_REQUEST, format!("invalid session id `{id}`"));
    }
    if let Err(response) =
        validate_session_project_scope(&state, &id, query.project_id.as_deref())
    {
        return response;
    }
    // Share the process-wide lock with the tool so version/entries are read consistently.
    // The global lock and disk read are blocking, so keep them off the async worker pool.
    let session_dir = state.session_dir.clone();
    let board_id = id.clone();
    let board = match tokio::task::spawn_blocking(move || {
        blackboard::with_blackboard_lock(|| blackboard::load_blackboard(&session_dir, &board_id))
    })
    .await
    {
        Ok(board) => board,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("blackboard task failed: {err}"),
            );
        }
    };
    if let Some(key) = query
        .key
        .as_deref()
        .map(str::trim)
        .filter(|key| !key.is_empty())
    {
        let Some(entry) = blackboard::find_entry(&board, key) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "ok": false,
                    "error": format!("blackboard entry `{key}` not found"),
                    "version": board.version,
                    "updated_at_ms": board.updated_at_ms,
                })),
            )
                .into_response();
        };
        return Json(json!({
            "ok": true,
            "version": board.version,
            "updated_at_ms": board.updated_at_ms,
            "key": entry.key,
            "entries": [entry],
        }))
        .into_response();
    }
    Json(json!({
        "ok": true,
        "version": board.version,
        "updated_at_ms": board.updated_at_ms,
        "entries": board.entries,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::blackboard::{BlackboardKind, BlackboardPost};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    fn make_state(dir: &TempDir) -> Arc<WebState> {
        let config = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            ..Config::default()
        };
        Arc::new(WebState::new(
            config,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ))
    }

    async fn send(app: &Router, method: &str, uri: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            panic!(
                "non-JSON response (content-type={content_type:?}): {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, value)
    }

    fn seed_board(state: &WebState, session_id: &str) {
        let mut board = blackboard::Blackboard::default();
        blackboard::post_entry(
            &mut board,
            BlackboardPost {
                key: Some("host:192.168.111.10".into()),
                title: Some("DC".into()),
                content: Some("LDAP + SMB".into()),
                kind: Some(BlackboardKind::Host),
                tags: Some(vec!["dc".into()]),
            },
            "main",
            100,
        )
        .unwrap();
        blackboard::post_entry(
            &mut board,
            BlackboardPost {
                key: Some("flag:flag.txt".into()),
                title: Some("flag".into()),
                content: Some("flag{example}".into()),
                kind: Some(BlackboardKind::Flag),
                tags: None,
            },
            "a123456",
            200,
        )
        .unwrap();
        blackboard::save_blackboard(&state.session_dir, session_id, &board).unwrap();
    }

    #[tokio::test]
    async fn get_blackboard_empty_missing_and_invalid_ids() {
        let dir = TempDir::new("web-blackboard-empty");
        let state = make_state(&dir);
        let app = super::super::router(Arc::clone(&state));

        // Missing board for an unknown session -> empty board, HTTP 200.
        let (status, body) = send(&app, "GET", "/api/sessions/no-such-session/blackboard").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["version"], 0);
        assert_eq!(body["updated_at_ms"], 0);
        assert_eq!(body["entries"], json!([]));

        // Invalid session id -> 400 JSON error.
        let (status, body) = send(&app, "GET", "/api/sessions/a.b/blackboard").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("invalid session id"), "{body}");
    }

    #[tokio::test]
    async fn get_blackboard_returns_board_and_supports_key_filter() {
        let dir = TempDir::new("web-blackboard-get");
        let state = make_state(&dir);
        seed_board(&state, "sess-1");
        let app = super::super::router(Arc::clone(&state));

        let (status, body) = send(&app, "GET", "/api/sessions/sess-1/blackboard").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["version"], 2);
        assert_eq!(body["updated_at_ms"], 200);
        let entries = body["entries"].as_array().expect("entries array");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["key"], "host:192.168.111.10");
        assert_eq!(entries[0]["title"], "DC");
        assert_eq!(entries[0]["content"], "LDAP + SMB");
        assert_eq!(entries[0]["kind"], "host");
        assert_eq!(entries[0]["tags"], json!(["dc"]));
        assert_eq!(entries[0]["author"], "main");
        assert!(entries[0].get("updated_by").is_none());
        assert_eq!(entries[0]["created_at_ms"], 100);
        assert_eq!(entries[0]["updated_at_ms"], 100);
        assert_eq!(entries[1]["key"], "flag:flag.txt");
        assert_eq!(entries[1]["kind"], "flag");
        assert_eq!(entries[1]["author"], "a123456");
        assert!(entries[1].get("tags").is_none(), "empty tags omitted");

        // ?key= filters to a single entry while keeping the board shape.
        let (status, body) =
            send(&app, "GET", "/api/sessions/sess-1/blackboard?key=flag:flag.txt").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["version"], 2);
        assert_eq!(body["key"], "flag:flag.txt");
        assert_eq!(body["entries"].as_array().unwrap().len(), 1);
        assert_eq!(body["entries"][0]["content"], "flag{example}");

        // Unknown key -> 404 with ok=false.
        let (status, body) =
            send(&app, "GET", "/api/sessions/sess-1/blackboard?key=missing").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["version"], 2);
        assert!(body["error"].as_str().unwrap().contains("missing"), "{body}");
    }

    #[tokio::test]
    async fn deleting_a_session_removes_its_blackboard_file() {
        let dir = TempDir::new("web-blackboard-delete");
        let state = make_state(&dir);
        seed_board(&state, "sess-del");
        let path = blackboard::blackboard_path(&state.session_dir, "sess-del").expect("board path");
        assert!(path.exists(), "seeded board file exists");
        let app = super::super::router(Arc::clone(&state));

        let (status, body) = send(&app, "DELETE", "/api/sessions/sess-del").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert!(!path.exists(), "blackboard file removed with the session");

        let (status, body) = send(&app, "GET", "/api/sessions/sess-del/blackboard").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["version"], 0);
        assert_eq!(body["entries"], json!([]));
    }

    #[tokio::test]
    async fn blackboard_read_waits_for_global_lock_without_blocking_runtime() {
        let dir = TempDir::new("web-blackboard-lock-async");
        let state = make_state(&dir);
        let app = super::super::router(Arc::clone(&state));
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            blackboard::with_blackboard_lock(|| {
                let _ = acquired_tx.send(());
                std::thread::sleep(std::time::Duration::from_millis(600));
            });
        });
        acquired_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("holder acquired blackboard lock");
        let tick_task = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            true
        });
        let started = tokio::time::Instant::now();
        let (status, body) = send(&app, "GET", "/api/sessions/sess-lock/blackboard").await;
        let waited = started.elapsed();
        // If the handler waited on the std mutex on the async worker, `tick_task` would not
        // have been scheduled during the wait and would still need its 100ms sleep here.
        let tick_scheduled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            tick_task,
        )
        .await;
        holder.join().unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["version"], 0);
        assert!(
            waited.as_millis() >= 300,
            "GET must wait for the global blackboard lock: {waited:?}"
        );
        assert!(
            tick_scheduled.is_ok(),
            "blackboard GET blocked the async runtime while waiting for the global lock"
        );
    }
}
