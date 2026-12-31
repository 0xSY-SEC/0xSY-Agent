//! HTTP API for the persistent asset dictionary (`/api/assets/dictionary*`).

use super::dictionary::{
    DictionaryStore, ExtractionOptions, parse_words_value, validate_dictionary_project_id,
};
use crate::web::WebState;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;

pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route(
            "/api/assets/dictionary",
            get(list_dictionary).post(add_dictionary).delete(delete_dictionary),
        )
        .route("/api/assets/dictionary/extractions", get(list_extractions))
        .route("/api/assets/dictionary/export", get(export_dictionary))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn clean_query(query: &HashMap<String, String>, key: &str) -> Option<String> {
    query
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_usize_query(
    query: &HashMap<String, String>,
    key: &str,
) -> Result<Option<usize>, String> {
    match clean_query(query, key) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("invalid `{key}` `{raw}` (expected a non-negative integer)")),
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

fn clean_owner_value(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn validate_scope_name(scope: &str) -> Result<(), String> {
    match scope {
        "global" | "project" | "all" => Ok(()),
        other => Err(format!(
            "invalid `scope` `{other}` (expected global, project or all)"
        )),
    }
}

fn ensure_project_exists(state: &WebState, project_id: Option<&str>) -> Result<(), Response> {
    if let Some(pid) = project_id {
        validate_dictionary_project_id(pid)
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, e))?;
        if state.projects.get(pid).is_none() {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("unknown project_id `{pid}`"),
            ));
        }
    }
    Ok(())
}

async fn list_dictionary(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let project_id = clean_query(&query, "project_id");
    let scope = clean_query(&query, "scope").unwrap_or_else(|| "all".to_string());
    if let Err(err) = validate_scope_name(&scope) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    if scope == "project" && project_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`project_id` is required when scope=project",
        );
    }
    if let Err(resp) = ensure_project_exists(&state, project_id.as_deref()) {
        return resp;
    }
    let offset = match parse_usize_query(&query, "offset") {
        Ok(v) => v.unwrap_or(0),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let limit = match parse_usize_query(&query, "limit") {
        Ok(v) => v.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let q = clean_query(&query, "q");
    let store = DictionaryStore::open_default();
    let items = match store.query(project_id.as_deref(), &scope, q.as_deref()) {
        Ok(items) => items,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let total = items.len();
    let page: Vec<_> = items.into_iter().skip(offset).take(limit).collect();
    Json(json!({
        "items": page,
        "total": total,
        "offset": offset,
        "limit": limit,
    }))
    .into_response()
}

async fn add_dictionary(
    State(state): State<Arc<WebState>>,
    body: Bytes,
) -> Response {
    let value: Value = match serde_json::from_slice(&body) {
        Ok(v @ Value::Object(_)) => v,
        Ok(_) => return json_error(StatusCode::BAD_REQUEST, "request body must be a JSON object"),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}")),
    };
    let obj = value.as_object().expect("object checked");
    let project_id = match clean_owner_value(obj, "project_id") {
        Ok(v) => v,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    if let Err(resp) = ensure_project_exists(&state, project_id.as_deref()) {
        return resp;
    }
    let raw_words = match obj.get("words") {
        Some(value) => match parse_words_value(value) {
            Ok(words) => words,
            Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
        },
        None => return json_error(StatusCode::BAD_REQUEST, "`words` is required"),
    };
    if raw_words.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "`words` must contain at least one word");
    }
    let mut store = DictionaryStore::open_default();
    let (added, updated, entries) = match store.add_manual_words(project_id.as_deref(), &raw_words) {
        Ok(result) => result,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let scope = if project_id.is_some() { "project" } else { "global" };
    let total = store
        .query(project_id.as_deref(), scope, None)
        .map(|items| items.len())
        .unwrap_or(0);
    Json(json!({
        "ok": true,
        "added": added,
        "updated": updated,
        "scope": scope,
        "project_id": project_id,
        "total": total,
        "items": entries,
    }))
    .into_response()
}

async fn delete_dictionary(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let mut project_id = clean_query(&query, "project_id");
    let mut session_id = clean_query(&query, "session_id");
    let mut scope_param = clean_query(&query, "scope")
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    let mut all = match parse_bool_query(&query, "all") {
        Ok(v) => v,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let mut words: Vec<String> = Vec::new();
    if let Some(word) = clean_query(&query, "word") {
        words.extend(
            word.split([',', ' ', '\n', '\t'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    if let Some(word_list) = clean_query(&query, "words") {
        words.extend(
            word_list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    if !body.iter().all(|b| b.is_ascii_whitespace()) {
        let value: Value = match serde_json::from_slice(&body) {
            Ok(v @ Value::Object(_)) => v,
            Ok(_) => return json_error(StatusCode::BAD_REQUEST, "request body must be a JSON object"),
            Err(err) => return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}")),
        };
        let obj = value.as_object().expect("object checked");
        if project_id.is_none() {
            project_id = match clean_owner_value(obj, "project_id") {
                Ok(v) => v,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
            };
        }
        if session_id.is_none() {
            session_id = match clean_owner_value(obj, "session_id") {
                Ok(v) => v,
                Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
            };
        }
        if let Some(value) = obj.get("all").filter(|v| !v.is_null()) {
            match value.as_bool() {
                Some(v) => all = v,
                None => return json_error(StatusCode::BAD_REQUEST, "`all` must be a boolean"),
            }
        }
        if let Some(value) = obj.get("scope").filter(|v| !v.is_null()) {
            match value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                Some(value) => scope_param = Some(value.to_ascii_lowercase()),
                None => return json_error(StatusCode::BAD_REQUEST, "`scope` must be a non-empty string"),
            }
        }
        if let Some(value) = obj.get("words").filter(|v| !v.is_null()) {
            match parse_words_value(value) {
                Ok(list) => words.extend(list),
                Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
            }
        }
        if let Some(value) = obj.get("word").filter(|v| !v.is_null()) {
            match value.as_str() {
                Some(word) if !word.trim().is_empty() => words.push(word.trim().to_string()),
                _ => return json_error(StatusCode::BAD_REQUEST, "`word` must be a non-empty string"),
            }
        }
    }
    // `all` must stand alone: combining it with a scope silently ignored the scope and wiped
    // the global dictionary plus every project dictionary.
    if all && (project_id.is_some() || session_id.is_some() || scope_param.is_some()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`all=true` cannot be combined with `project_id`, `session_id` or `scope`; pass `all=true` alone for a full clear or use `scope=global` / a project filter without `all`",
        );
    }
    let global_only = match scope_param.as_deref() {
        None => false,
        Some("global") => true,
        Some("project") => false,
        Some(other) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid `scope` `{other}` (expected global or project)"),
            );
        }
    };
    if global_only && (project_id.is_some() || session_id.is_some()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`scope=global` cannot be combined with `project_id` or `session_id`; use `all=true` alone for a full clear",
        );
    }
    if scope_param.as_deref() == Some("project") && project_id.is_none() && session_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`scope=project` requires `project_id` or `session_id`",
        );
    }
    if !all && !global_only && project_id.is_none() && session_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "refusing to delete dictionary words: specify `project_id` or `session_id`, pass `scope=global` to clear only the global dictionary, or pass `all=true` to confirm a full clear",
        );
    }
    if let Err(resp) = ensure_project_exists(&state, project_id.as_deref()) {
        return resp;
    }
    if let Some(sid) = session_id.as_deref()
        && crate::session::validate_session_id(sid).is_err()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `session_id` `{sid}`"),
        );
    }
    let session_project = session_id
        .as_deref()
        .and_then(|sid| state.projects.project_for_session(&state.session_dir, sid));
    if let (Some(pid), Some(sid)) = (project_id.as_deref(), session_id.as_deref()) {
        match session_project.as_deref() {
            Some(sp) if sp == pid => {}
            Some(sp) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` belongs to project `{sp}`, not `{pid}`"),
                );
            }
            None => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` does not belong to project `{pid}`"),
                );
            }
        }
    }
    // Dictionary entries are stored per project (plus the global layer), with no session
    // attribution: a session-only scope maps to the session's owning project.
    let scope_project = project_id.or(session_project);
    if !all && !global_only && scope_project.is_none() {
        return Json(json!({ "ok": true, "deleted": 0 })).into_response();
    }
    let words_opt = if words.is_empty() { None } else { Some(words) };
    let mut store = DictionaryStore::open_default();
    let result = if global_only {
        store.delete_global(words_opt.as_deref())
    } else {
        store.delete(scope_project.as_deref(), all, words_opt.as_deref())
    };
    match result {
        Ok(deleted) => Json(json!({ "ok": true, "deleted": deleted })).into_response(),
        Err(err) => json_error(StatusCode::BAD_REQUEST, err),
    }
}

async fn list_extractions(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let project_id = clean_query(&query, "project_id");
    if let Err(resp) = ensure_project_exists(&state, project_id.as_deref()) {
        return resp;
    }
    let offset = match parse_usize_query(&query, "offset") {
        Ok(v) => v.unwrap_or(0),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let limit = match parse_usize_query(&query, "limit") {
        Ok(v) => v.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let store = DictionaryStore::open_default();
    let items = store.list_extractions(project_id.as_deref());
    let total = items.len();
    let page: Vec<_> = items.into_iter().skip(offset).take(limit).collect();
    Json(json!({
        "items": page,
        "total": total,
        "offset": offset,
        "limit": limit,
    }))
    .into_response()
}

async fn export_dictionary(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let project_id = clean_query(&query, "project_id");
    let scope = clean_query(&query, "scope").unwrap_or_else(|| "all".to_string());
    if let Err(err) = validate_scope_name(&scope) {
        return json_error(StatusCode::BAD_REQUEST, err);
    }
    if scope == "project" && project_id.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "`project_id` is required when scope=project",
        );
    }
    if let Err(resp) = ensure_project_exists(&state, project_id.as_deref()) {
        return resp;
    }
    let store = DictionaryStore::open_default();
    let items = match store.query(project_id.as_deref(), &scope, None) {
        Ok(items) => items,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, err),
    };
    let mut text = String::new();
    for item in items {
        text.push_str(&item.word);
        text.push('\n');
    }
    let filename = match (scope.as_str(), project_id.as_deref()) {
        ("project", Some(pid)) => format!("dictionary-project-{pid}.txt"),
        ("global", _) => "dictionary-global.txt".to_string(),
        _ => "dictionary-all.txt".to_string(),
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(Body::from(text))
        .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "cannot build export"))
}

/// Test/integration helper exposed for module tests: extract and record into the default store.
pub fn record_extraction_for_tests(
    project_id: Option<&str>,
    root_domain: &str,
    domains: &[String],
    channel: &str,
    auto_add: bool,
) -> Result<super::dictionary::DictionaryExtractionRecord, String> {
    let mut store = DictionaryStore::open_default();
    store.extract_and_record(ExtractionOptions {
        project_id,
        root_domain,
        domains,
        channel,
        auto_add,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_state(dir: &TempDir) -> (Arc<WebState>, String, String) {
        let cfg = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            ..Config::default()
        };
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let cwd = dir.path().to_string_lossy().into_owned();
        let a = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Dict A".into(),
                description: None,
                color: None,
                cwd: Some(cwd.clone()),
                scope: None,
            })
            .unwrap()
            .id;
        let b = state
            .projects
            .create(&crate::projects::ProjectInput {
                name: "Dict B".into(),
                description: None,
                color: None,
                cwd: Some(cwd),
                scope: None,
            })
            .unwrap()
            .id;
        (state, a, b)
    }

    fn app(state: &Arc<WebState>) -> Router {
        super::router().with_state(Arc::clone(state))
    }

    async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value, String) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let text = String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        (status, value, text)
    }

    fn post_json(uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn delete(uri: &str) -> Request<Body> {
        Request::builder()
            .method("DELETE")
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn dictionary_api_validates_parameters_and_isolates_projects() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("dict-api").await;
        let dir = TempDir::new("dict-api");
        let (state, proj_a, proj_b) = test_state(&dir);
        let app = app(&state);

        // Manual add: global + project A + project B.
        let (st, v, _) = send(
            &app,
            post_json("/api/assets/dictionary", json!({"words": "globalone, globaltwo"})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["added"], 2);
        assert_eq!(v["scope"], "global");
        let (st, v, _) = send(
            &app,
            post_json(
                "/api/assets/dictionary",
                json!({"project_id": proj_a, "words": ["alphaword", "betaword"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["added"], 2);
        let (st, _, _) = send(
            &app,
            post_json(
                "/api/assets/dictionary",
                json!({"project_id": proj_b, "words": ["gammaword"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Project isolation: project A project-scope only lists A's project dictionary.
        let (st, v, _) = send(
            &app,
            get(&format!(
                "/api/assets/dictionary?project_id={proj_a}&scope=project"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 2, "{v}");
        let words: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["word"].as_str().unwrap()).collect();
        assert!(words.contains(&"alphaword") && words.contains(&"betaword"), "{words:?}");
        assert!(!words.contains(&"gammaword") && !words.contains(&"globalone"), "{words:?}");
        // scope=all with project A includes global + A project, never project B.
        let (_, v, _) = send(
            &app,
            get(&format!("/api/assets/dictionary?project_id={proj_a}&scope=all")),
        )
        .await;
        let words: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["word"].as_str().unwrap()).collect();
        assert!(words.contains(&"globalone") && words.contains(&"alphaword"), "{words:?}");
        assert!(!words.contains(&"gammaword"), "{words:?}");
        // q + pagination.
        let (_, v, _) = send(
            &app,
            get(&format!(
                "/api/assets/dictionary?project_id={proj_a}&scope=all&q=ALPHA&offset=0&limit=10"
            )),
        )
        .await;
        assert_eq!(v["total"], 1);
        assert_eq!(v["items"][0]["word"], "alphaword");
        assert_eq!(v["items"][0]["scope"], "project");

        // Parameter validation.
        for uri in [
            "/api/assets/dictionary?scope=bogus",
            "/api/assets/dictionary?scope=project",
            "/api/assets/dictionary?project_id=missing-project",
            "/api/assets/dictionary?offset=abc",
            "/api/assets/dictionary?limit=xyz",
        ] {
            let (st, v, _) = send(&app, get(uri)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {v}");
        }
        let (st, v, _) = send(&app, post_json("/api/assets/dictionary", json!({"words": []}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v, _) = send(
            &app,
            post_json("/api/assets/dictionary", json!({"project_id": "missing", "words": ["x"]})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");

        // Export text format (one word per line).
        let res = app
            .clone()
            .oneshot(get(&format!(
                "/api/assets/dictionary/export?project_id={proj_a}&scope=project"
            )))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("attachment")));
        let text = String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.contains(&"alphaword") && lines.contains(&"betaword"), "{text}");
        assert!(!lines.contains(&"gammaword"), "{text}");

        // Extraction records are filtered per project.
        crate::assets::dictionary::record_extraction(
            Some(&proj_a),
            "example.com",
            &["api.example.com".to_string(), "dev-shop.example.com".to_string()],
            "dns",
            true,
        )
        .unwrap();
        let (st, v, _) = send(
            &app,
            get(&format!(
                "/api/assets/dictionary/extractions?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["total"], 1, "{v}");
        assert_eq!(v["items"][0]["channel"], "dns");
        assert_eq!(v["items"][0]["domains_processed"], 2);
        let word_entries = v["items"][0]["words"].as_array().unwrap();
        assert!(word_entries.iter().any(|w| w["word"] == "api"
            && w["domains"].as_array().unwrap().iter().any(|d| d == "api.example.com")), "{v}");
        let (_, v, _) = send(
            &app,
            get(&format!(
                "/api/assets/dictionary/extractions?project_id={proj_b}"
            )),
        )
        .await;
        assert_eq!(v["total"], 0, "{v}");

        // DELETE requires project_id or all=true.
        let (st, v, _) = send(&app, delete("/api/assets/dictionary")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        let (st, v, _) = send(
            &app,
            delete(&format!(
                "/api/assets/dictionary?project_id={proj_a}&word=alphaword"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1);
        let (_, v, _) = send(
            &app,
            get(&format!("/api/assets/dictionary?project_id={proj_a}&scope=project")),
        )
        .await;
        let remaining: Vec<&str> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["word"].as_str().unwrap())
            .collect();
        assert!(remaining.contains(&"betaword"), "{remaining:?}");
        assert!(!remaining.contains(&"alphaword"), "{remaining:?}");
        // all=true clears every dictionary (project B + global gone).
        let (st, v, _) = send(&app, delete("/api/assets/dictionary?all=true")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (_, v, _) = send(&app, get("/api/assets/dictionary?scope=all")).await;
        assert_eq!(v["total"], 0, "{v}");
    }

    async fn dictionary_totals(app: &Router, proj_a: &str, proj_b: &str) -> (u64, u64, u64) {
        let (_, g, _) = send(app, get("/api/assets/dictionary?scope=global")).await;
        let (_, a, _) = send(
            app,
            get(&format!(
                "/api/assets/dictionary?project_id={proj_a}&scope=project"
            )),
        )
        .await;
        let (_, b, _) = send(
            app,
            get(&format!(
                "/api/assets/dictionary?project_id={proj_b}&scope=project"
            )),
        )
        .await;
        (
            g["total"].as_u64().unwrap_or(0),
            a["total"].as_u64().unwrap_or(0),
            b["total"].as_u64().unwrap_or(0),
        )
    }

    #[tokio::test]
    async fn dictionary_clear_scope_matrix_rejects_conflicts_and_isolates_projects() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("dict-clear-matrix").await;
        let dir = TempDir::new("dict-clear-matrix");
        let (state, proj_a, proj_b) = test_state(&dir);
        for (sid, pid) in [("sess-a", proj_a.as_str()), ("sess-b", proj_b.as_str())] {
            let mut meta = crate::session_meta::SessionMeta::fresh(
                sid,
                "dict clear session",
                state.session_dir.to_string_lossy().into_owned(),
            );
            meta.project_id = Some(pid.to_string());
            crate::session_meta::save(&state.session_dir, &meta).unwrap();
        }
        let app = app(&state);

        // Global + project A + project B dictionaries.
        let (st, v, _) = send(
            &app,
            post_json("/api/assets/dictionary", json!({"words": ["globalword"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v, _) = send(
            &app,
            post_json(
                "/api/assets/dictionary",
                json!({"project_id": proj_a, "words": ["alphaword"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let (st, v, _) = send(
            &app,
            post_json(
                "/api/assets/dictionary",
                json!({"project_id": proj_b, "words": ["betaword"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));

        // Nothing specified -> 400 and nothing deleted.
        let (st, v, _) = send(&app, delete("/api/assets/dictionary")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));

        // all=true combined with project_id -> 400 and nothing deleted.
        let (st, v, _) = send(
            &app,
            delete(&format!(
                "/api/assets/dictionary?all=true&project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));

        // all=true combined with session_id -> 400 and nothing deleted.
        let (st, v, _) = send(
            &app,
            delete("/api/assets/dictionary?all=true&session_id=sess-a"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));

        // all=true in the JSON body combined with a query scope -> 400 and nothing deleted.
        let req = Request::builder()
            .method("DELETE")
            .uri(&format!("/api/assets/dictionary?project_id={proj_a}"))
            .header("content-type", "application/json")
            .body(Body::from(json!({"all": true}).to_string()))
            .unwrap();
        let (st, v, _) = send(&app, req).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("cannot be combined"), "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));

        // Conflicting project_id/session_id -> 403 and nothing deleted.
        let (st, v, _) = send(
            &app,
            delete(&format!(
                "/api/assets/dictionary?project_id={proj_a}&session_id=sess-b"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));

        // Project-scoped clear removes only that project's dictionary.
        let (st, v, _) = send(
            &app,
            delete(&format!(
                "/api/assets/dictionary?project_id={proj_a}"
            )),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 0, 1));

        // Session-only scope maps to the session's owning project (A).
        let (st, v, _) = send(
            &app,
            post_json(
                "/api/assets/dictionary",
                json!({"project_id": proj_a, "words": ["alphatwo"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));
        let (st, v, _) = send(
            &app,
            delete("/api/assets/dictionary?session_id=sess-a"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 0, 1));

        // scope=global clears ONLY the global dictionary; project dictionaries stay intact.
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 0, 1));
        let (st, v, _) = send(&app, delete("/api/assets/dictionary?scope=global")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 1, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (0, 0, 1));

        // scope=global conflicts with project/session/all and deletes nothing.
        for url in [
            format!("/api/assets/dictionary?scope=global&project_id={proj_a}"),
            format!("/api/assets/dictionary?scope=global&session_id=sess-a"),
            "/api/assets/dictionary?scope=global&all=true".to_string(),
        ] {
            let (st, v, _) = send(&app, delete(&url)).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{url}: {v}");
            assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (0, 0, 1));
        }
        // Restore the global word so the full-clear assertion below expects three deletions.
        let (st, v, _) = send(
            &app,
            post_json("/api/assets/dictionary", json!({"words": ["globalword"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 0, 1));

        // all=true alone clears every dictionary (global + all projects).
        let (st, v, _) = send(
            &app,
            post_json(
                "/api/assets/dictionary",
                json!({"project_id": proj_a, "words": ["alphabet"]}),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (1, 1, 1));
        let (st, v, _) = send(&app, delete("/api/assets/dictionary?all=true")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["deleted"], 3, "{v}");
        assert_eq!(dictionary_totals(&app, &proj_a, &proj_b).await, (0, 0, 0));
    }
}
