//! Project working-directory file browser endpoints (`/api/files/*`).
//!
//! * `GET /api/files/list?project_id=<id>&path=<relative>` — list one directory under the
//!   project's `cwd` (root defaults to the default project when `project_id` is omitted/blank).
//! * `GET /api/files/read?project_id=<id>&path=<relative>&limit=<bytes>` — read a bounded
//!   prefix of a text file (binary files are flagged and returned with empty content).
//!
//! Security: every requested `path` must be relative to the project root; `..`, absolute /
//! prefix components (including Windows drive letters and backslashes) are rejected, and the
//! canonicalized target (after resolving symlinks) must stay inside the canonical root.

use super::WebState;
use super::api::json_error;
use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

/// Default number of bytes returned by `GET /api/files/read`.
const DEFAULT_READ_LIMIT: usize = 262_144;
/// Minimum `limit` accepted (clamped) by `GET /api/files/read`.
const MIN_READ_LIMIT: usize = 1;
/// Maximum `limit` accepted (clamped) by `GET /api/files/read`.
const MAX_READ_LIMIT: usize = 1_048_576;

/// Routes owned by the file browser API (merged before `api`'s `/api/{*rest}` fallback).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/files/list", get(list_files))
        .route("/api/files/read", get(read_file))
}

#[derive(Debug, Serialize)]
struct FileEntry {
    name: String,
    path: String,
    kind: &'static str,
    size: u64,
    modified_ms: u64,
    symlink: bool,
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

fn resolve_project(
    state: &WebState,
    project_id: Option<&str>,
) -> Result<crate::projects::Project, Response> {
    let project_id = project_id.map(str::trim).unwrap_or("");
    if project_id.is_empty() {
        return state
            .projects
            .default_project()
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "default project not found"));
    }
    validate_project_id(project_id)?;
    state
        .projects
        .get(project_id)
        .ok_or_else(|| json_error(StatusCode::NOT_FOUND, format!("project not found: {project_id}")))
}

fn fs_error(not_found_message: &str, err: &std::io::Error) -> Response {
    match err.kind() {
        std::io::ErrorKind::NotFound => json_error(StatusCode::NOT_FOUND, not_found_message),
        std::io::ErrorKind::PermissionDenied => {
            json_error(StatusCode::FORBIDDEN, "permission denied")
        }
        _ => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("filesystem error: {err}"),
        ),
    }
}

fn canonical_dir_root(raw: &Path) -> Result<PathBuf, Response> {
    if !raw.is_absolute() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "project root must be an absolute path",
        ));
    }
    let canonical =
        std::fs::canonicalize(raw).map_err(|err| fs_error("project root not found", &err))?;
    let metadata =
        std::fs::metadata(&canonical).map_err(|err| fs_error("project root not found", &err))?;
    if !metadata.is_dir() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "project root is not a directory",
        ));
    }
    Ok(canonical)
}

fn canonical_project_root(
    state: &WebState,
    project: &crate::projects::Project,
) -> Result<PathBuf, Response> {
    let raw = match project.cwd.trim() {
        "" => state.cwd.clone(),
        cwd => PathBuf::from(cwd),
    };
    canonical_dir_root(&raw)
}

/// Resolve the file-browser root: an explicit `session_id` uses the session's effective cwd
/// (`meta.cwd` → owning project's cwd → global cwd); otherwise the project cwd is used.
/// Passing both `session_id` and a different `project_id` is a 400 conflict (never silently
/// ignored).
fn resolve_file_root(
    state: &WebState,
    query: &HashMap<String, String>,
) -> Result<(PathBuf, String, String), Response> {
    let session_id = query
        .get("session_id")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let requested_project_id = query
        .get("project_id")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    if let Some(session_id) = session_id {
        crate::session::validate_session_id(session_id)
            .map_err(|err| json_error(StatusCode::BAD_REQUEST, err.to_string()))?;
        let meta = crate::session_meta::load(&state.session_dir, session_id);
        let effective_project = state.session_project_id(meta.as_ref());
        if let Some(requested) = requested_project_id {
            validate_project_id(requested)?;
            if effective_project.as_deref() != Some(requested) {
                return Err(json_error(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "session_id `{session_id}` and project_id `{requested}` conflict"
                    ),
                ));
            }
        }
        let raw = state.effective_session_cwd(meta.as_ref());
        let root = canonical_dir_root(&raw)?;
        let project_id = effective_project.unwrap_or_default();
        let project_name = state
            .project_name(Some(project_id.as_str()))
            .unwrap_or_else(|| "会话工作目录".to_string());
        return Ok((root, project_id, project_name));
    }
    let project = resolve_project(state, requested_project_id)?;
    let root = canonical_project_root(state, &project)?;
    Ok((root, project.id, project.name))
}

/// Normalize a user-supplied relative path to `/`-separated segments without `.`/empty parts.
fn normalize_rel_path(raw: &str) -> Result<String, &'static str> {
    if raw.contains('\0') {
        return Err("invalid path");
    }
    if raw.contains('\\') {
        return Err("invalid path: backslashes are not allowed");
    }
    if raw.starts_with('/') {
        return Err("invalid path: absolute paths are not allowed");
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err("invalid path: parent directory segments are not allowed");
        }
        if segments.is_empty() && looks_like_drive_prefix(segment) {
            return Err("invalid path: absolute paths are not allowed");
        }
        segments.push(segment);
    }
    Ok(segments.join("/"))
}

fn looks_like_drive_prefix(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn join_rel_path(root: &Path, rel: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for segment in rel.split('/') {
        if !segment.is_empty() {
            path.push(segment);
        }
    }
    path
}

/// Path components that are never exposed through the file browser. Kept aligned with the
/// browser `upload_file` blacklist (`src/tools/browser.rs`) so reading and uploading cannot be
/// abused to exfiltrate credentials/keys.
fn is_sensitive_component(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with(".env") {
        return true;
    }
    matches!(
        lower.as_str(),
        ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | ".docker"
            | ".git"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "authorized_keys"
            | "known_hosts"
            | "credentials"
            | "credentials.json"
            | "config.json"
            | "secrets.json"
            | "master.key"
    )
}

/// Reject any sensitive component in the requested relative path or in the canonical target
/// (resolved relative to `root`, so harmless-looking symlinks into `.env`/`.ssh` are blocked).
fn check_not_sensitive(root: &Path, target: &Path, rel: &str) -> Result<(), Response> {
    if let Some(segment) = rel.split('/').find(|segment| is_sensitive_component(segment)) {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            format!("refusing to access sensitive path component `{segment}`"),
        ));
    }
    if let Ok(relative_target) = target.strip_prefix(root) {
        for component in relative_target.components() {
            if let std::path::Component::Normal(part) = component {
                let name = part.to_string_lossy();
                if is_sensitive_component(&name) {
                    return Err(json_error(
                        StatusCode::FORBIDDEN,
                        format!("refusing to access sensitive path component `{name}`"),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Canonicalize `rel` under `root` and ensure the resolved target stays inside `root`
/// (rejects symlink escapes).
fn resolve_target(root: &Path, rel: &str) -> Result<PathBuf, Response> {
    let candidate = join_rel_path(root, rel);
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|err| fs_error(&format!("path not found: {rel}"), &err))?;
    if !canonical.starts_with(root) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "path escapes the project root",
        ));
    }
    Ok(canonical)
}

fn parent_rel(rel: &str) -> Option<String> {
    if rel.is_empty() {
        return None;
    }
    Some(
        rel.rsplit_once('/')
            .map(|(parent, _)| parent.to_string())
            .unwrap_or_default(),
    )
}

fn modified_ms(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn parse_limit(raw: Option<&str>) -> Result<usize, Response> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_READ_LIMIT);
    };
    let value: i128 = raw.parse().map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid `limit` `{raw}` (expected an integer)"),
        )
    })?;
    Ok(value.clamp(MIN_READ_LIMIT as i128, MAX_READ_LIMIT as i128) as usize)
}

fn classify_content(bytes: &[u8], truncated: bool) -> (&'static str, String) {
    if bytes.contains(&0) {
        return ("binary", String::new());
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => ("text", text.to_string()),
        Err(err) if truncated && err.error_len().is_none() => {
            // Truncation cut a multi-byte character at the limit: keep the valid prefix.
            let valid = &bytes[..err.valid_up_to()];
            ("text", String::from_utf8_lossy(valid).into_owned())
        }
        Err(_) => ("binary", String::new()),
    }
}

async fn list_files(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    // Directory traversal / metadata reads can be slow on network filesystems; keep them off
    // the async worker threads.
    match tokio::task::spawn_blocking(move || list_files_blocking(&state, &query)).await {
        Ok(response) => response,
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("filesystem task failed: {err}"),
        ),
    }
}

fn list_files_blocking(state: &WebState, query: &HashMap<String, String>) -> Response {
    let (root, project_id, project_name) = match resolve_file_root(state, query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let rel = match normalize_rel_path(query.get("path").map(String::as_str).unwrap_or("")) {
        Ok(rel) => rel,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    let target = match resolve_target(&root, &rel) {
        Ok(target) => target,
        Err(response) => return response,
    };
    if let Err(response) = check_not_sensitive(&root, &target, &rel) {
        return response;
    }
    match std::fs::metadata(&target) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return json_error(StatusCode::BAD_REQUEST, "path is not a directory"),
        Err(err) => return fs_error(&format!("path not found: {rel}"), &err),
    }
    let read_dir = match std::fs::read_dir(&target) {
        Ok(read_dir) => read_dir,
        Err(err) => return fs_error(&format!("directory not readable: {rel}"), &err),
    };
    let mut entries: Vec<FileEntry> = Vec::new();
    for item in read_dir {
        let Ok(item) = item else { continue };
        let name = item.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let Ok(metadata) = std::fs::symlink_metadata(item.path()) else {
            continue;
        };
        let file_type = metadata.file_type();
        let symlink = file_type.is_symlink();
        let kind = if file_type.is_dir() { "dir" } else { "file" };
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        entries.push(FileEntry {
            name,
            path,
            kind,
            size: metadata.len(),
            modified_ms: modified_ms(&metadata),
            symlink,
        });
    }
    entries.sort_by(|a, b| {
        let a_is_dir = a.kind == "dir";
        let b_is_dir = b.kind == "dir";
        b_is_dir
            .cmp(&a_is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Json(json!({
        "ok": true,
        "project_id": project_id,
        "project_name": project_name,
        "root": root.to_string_lossy(),
        "path": rel,
        "parent": parent_rel(&rel),
        "entries": entries,
    }))
    .into_response()
}

async fn read_file(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    // File metadata / open / read are blocking; run them on the blocking pool.
    match tokio::task::spawn_blocking(move || read_file_blocking(&state, &query)).await {
        Ok(response) => response,
        Err(err) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("filesystem task failed: {err}"),
        ),
    }
}

fn read_file_blocking(state: &WebState, query: &HashMap<String, String>) -> Response {
    let (root, _project_id, _project_name) = match resolve_file_root(state, query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let rel = match normalize_rel_path(query.get("path").map(String::as_str).unwrap_or("")) {
        Ok(rel) => rel,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    if rel.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "path is required");
    }
    let limit = match parse_limit(query.get("limit").map(String::as_str)) {
        Ok(limit) => limit,
        Err(response) => return response,
    };
    let target = match resolve_target(&root, &rel) {
        Ok(target) => target,
        Err(response) => return response,
    };
    if let Err(response) = check_not_sensitive(&root, &target, &rel) {
        return response;
    }
    let metadata = match std::fs::metadata(&target) {
        Ok(metadata) => metadata,
        Err(err) => return fs_error(&format!("path not found: {rel}"), &err),
    };
    if metadata.is_dir() {
        return json_error(StatusCode::BAD_REQUEST, "path is a directory, not a file");
    }
    if !metadata.is_file() {
        return json_error(StatusCode::BAD_REQUEST, "path is not a regular file");
    }
    let file = match std::fs::File::open(&target) {
        Ok(file) => file,
        Err(err) => return fs_error(&format!("file not readable: {rel}"), &err),
    };
    let mut buffer = Vec::with_capacity(limit.min(16 * 1024) + 1);
    let mut handle = file.take((limit as u64) + 1);
    if let Err(err) = handle.read_to_end(&mut buffer) {
        return fs_error("file not readable", &err);
    }
    let truncated = buffer.len() > limit;
    if truncated {
        buffer.truncate(limit);
    }
    let (kind, content) = classify_content(&buffer, truncated);
    let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_string();
    Json(json!({
        "ok": true,
        "root": root.to_string_lossy(),
        "path": rel,
        "name": name,
        "size": metadata.len(),
        "modified_ms": modified_ms(&metadata),
        "truncated": truncated,
        "kind": kind,
        "content": content,
        "limit_bytes": limit,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};
    use tower::ServiceExt;

    fn test_state(dir: &TempDir, static_dir: Option<PathBuf>) -> Arc<WebState> {
        let config = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            wait_background_on_end: false,
            traffic_persist: false,
            ..Config::default()
        };
        Arc::new(WebState::new(
            config,
            Arc::new(ScriptedProvider::new(Vec::new())),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            static_dir,
        ))
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            panic!(
                "non-JSON response (status={status}): {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, value)
    }

    async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
        let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        send(app, request).await
    }

    async fn get_raw(app: &Router, uri: &str) -> (StatusCode, Option<String>, String) {
        let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            content_type,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    async fn create_project(app: &Router, name: &str, cwd: &Path) -> Value {
        let request = Request::builder()
            .method("POST")
            .uri("/api/projects")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "name": name, "cwd": cwd.to_string_lossy() }).to_string(),
            ))
            .unwrap();
        let (status, body) = send(app, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["project"].clone()
    }

    #[tokio::test]
    async fn list_root_subdir_entries_and_sorting() {
        let dir = TempDir::new("files-api-list");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join(".config")).unwrap();
        std::fs::create_dir_all(root.join("alpha")).unwrap();
        std::fs::create_dir_all(root.join("Zeta")).unwrap();
        std::fs::create_dir_all(root.join("src").join("app")).unwrap();
        std::fs::write(root.join("README.md"), "hello").unwrap();
        std::fs::write(root.join("Beta.txt"), "B").unwrap();
        std::fs::write(root.join("aardvark.txt"), "aa").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        std::fs::write(root.join("src").join("lib.rs"), "pub").unwrap();
        std::fs::write(root.join("src").join("app").join("main.rs"), "fn main() {}").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        let (status, body) =
            get_json(&app, &format!("/api/files/list?project_id={project_id}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["project_id"], project_id);
        assert_eq!(body["project_name"], "Work");
        assert_eq!(
            body["root"],
            std::fs::canonicalize(&root).unwrap().display().to_string()
        );
        assert_eq!(body["path"], "");
        assert!(body["parent"].is_null(), "{body}");
        let entries = body["entries"].as_array().expect("entries array");
        let names: Vec<&str> = entries
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                ".config",
                "alpha",
                "src",
                "Zeta",
                ".env",
                "aardvark.txt",
                "Beta.txt",
                "README.md",
            ]
        );
        let kinds: Vec<&str> = entries
            .iter()
            .map(|entry| entry["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            vec!["dir", "dir", "dir", "dir", "file", "file", "file", "file"]
        );
        for entry in entries {
            assert_eq!(entry["symlink"], false, "{entry}");
            assert!(entry["modified_ms"].as_u64().is_some(), "{entry}");
        }
        let readme = entries
            .iter()
            .find(|entry| entry["name"] == "README.md")
            .unwrap();
        assert_eq!(readme["path"], "README.md");
        assert_eq!(readme["size"], 5);
        let src = entries.iter().find(|entry| entry["name"] == "src").unwrap();
        assert_eq!(src["path"], "src");
        assert_eq!(src["kind"], "dir");

        // Subdirectory listing: normalized path, parent and entry paths.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}&path=src/app"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["path"], "src/app");
        assert_eq!(body["parent"], "src");
        let entries = body["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{body}");
        assert_eq!(entries[0]["name"], "main.rs");
        assert_eq!(entries[0]["path"], "src/app/main.rs");
        assert_eq!(entries[0]["kind"], "file");
        assert_eq!(entries[0]["size"], "fn main() {}".len());

        // Trailing slash and `.` segments normalize to the same relative path.
        for raw in ["src/app/", "src/./app", "./src/app"] {
            let (status, body) = get_json(
                &app,
                &format!("/api/files/list?project_id={project_id}&path={raw}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{raw}: {body}");
            assert_eq!(body["path"], "src/app", "{raw}");
        }

        // One level below root has an empty-string parent, not null.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}&path=src"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["path"], "src");
        assert_eq!(body["parent"], "");
        let names: Vec<&str> = body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["app", "lib.rs"]);
    }

    #[tokio::test]
    async fn default_project_is_used_when_project_id_is_omitted_or_blank() {
        let dir = TempDir::new("files-api-default");
        let work = dir.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(dir.path().join("root.txt"), "root file").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let (status, list) = get_json(&app, "/api/projects").await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let default_id = list["projects"][0]["id"].as_str().unwrap().to_string();

        for uri in [
            "/api/files/list".to_string(),
            "/api/files/list?project_id=".to_string(),
            "/api/files/list?project_id=%20%20".to_string(),
        ] {
            let (status, body) = get_json(&app, &uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            assert_eq!(body["project_id"], default_id, "{uri}");
            assert_eq!(body["project_name"], "默认项目", "{uri}");
            assert_eq!(
                body["root"],
                std::fs::canonicalize(dir.path()).unwrap().display().to_string(),
                "{uri}"
            );
            assert_eq!(body["path"], "", "{uri}");
            let names: Vec<&str> = body["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["name"].as_str().unwrap())
                .collect();
            assert!(names.contains(&"root.txt"), "{uri}: {names:?}");
            assert!(names.contains(&"work"), "{uri}: {names:?}");
        }

        let (status, body) = get_json(&app, "/api/files/read?path=root.txt").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["content"], "root file");
        assert_eq!(body["path"], "root.txt");
    }

    #[tokio::test]
    async fn read_text_file_truncation_clamps_and_errors() {
        let dir = TempDir::new("files-api-read");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("README.md"), "hello 世界\n").unwrap();
        std::fs::write(root.join("big.txt"), vec![b'a'; 300_000]).unwrap();
        std::fs::write(root.join("empty.txt"), b"").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let read_uri = |path: &str, extra: &str| {
            format!("/api/files/read?project_id={project_id}&path={path}{extra}")
        };

        // Full small text file.
        let (status, body) = get_json(&app, &read_uri("README.md", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(
            body["root"],
            std::fs::canonicalize(&root).unwrap().display().to_string()
        );
        assert_eq!(body["path"], "README.md");
        assert_eq!(body["name"], "README.md");
        assert_eq!(body["size"], 13);
        assert!(body["modified_ms"].as_u64().unwrap() > 0, "{body}");
        assert_eq!(body["truncated"], false);
        assert_eq!(body["kind"], "text");
        assert_eq!(body["content"], "hello 世界\n");
        assert_eq!(body["limit_bytes"], DEFAULT_READ_LIMIT);

        // Default limit truncates a large text file without loading it all.
        let (status, body) = get_json(&app, &read_uri("big.txt", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["size"], 300_000);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["kind"], "text");
        assert_eq!(body["content"].as_str().unwrap().len(), DEFAULT_READ_LIMIT);
        assert_eq!(body["limit_bytes"], DEFAULT_READ_LIMIT);

        // A custom limit cutting a multi-byte UTF-8 sequence keeps the valid prefix as text.
        let (status, body) = get_json(&app, &read_uri("README.md", "&limit=10")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["limit_bytes"], 10);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["kind"], "text");
        assert_eq!(body["content"], "hello 世");

        // Limits are clamped to 1..=1048576.
        let (status, body) = get_json(&app, &read_uri("README.md", "&limit=0")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["limit_bytes"], 1);
        assert_eq!(body["content"], "h");
        assert_eq!(body["truncated"], true);
        let (status, body) = get_json(&app, &read_uri("README.md", "&limit=-5")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["limit_bytes"], 1);
        assert_eq!(body["content"], "h");
        assert_eq!(body["truncated"], true);
        let (status, body) = get_json(&app, &read_uri("README.md", "&limit=2000000")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["limit_bytes"], MAX_READ_LIMIT);
        assert_eq!(body["truncated"], false);
        assert_eq!(body["content"], "hello 世界\n");

        // Invalid limit is rejected with a JSON error.
        let (status, body) = get_json(&app, &read_uri("README.md", "&limit=abc")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("limit"), "{body}");

        // Empty file is valid text.
        let (status, body) = get_json(&app, &read_uri("empty.txt", "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["kind"], "text");
        assert_eq!(body["content"], "");
        assert_eq!(body["size"], 0);
        assert_eq!(body["truncated"], false);

        // Directory, missing path and missing file errors.
        let (status, body) = get_json(&app, &read_uri("sub", "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("directory"), "{body}");
        let (status, body) = get_json(&app, &read_uri("missing.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body["error"].as_str().unwrap().contains("path not found"), "{body}");
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("path is required"), "{body}");
        let (status, body) = get_json(&app, &read_uri(".", "")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    #[tokio::test]
    async fn read_flags_binary_files_without_content() {
        let dir = TempDir::new("files-api-binary");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("image.png"),
            [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0xFF],
        )
        .unwrap();
        std::fs::write(root.join("raw.bin"), [0xFF, 0xFE, 0xFD, 0xFC]).unwrap();
        std::fs::write(root.join("text.txt"), "plain text").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        // NUL byte → binary.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=image.png"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["kind"], "binary");
        assert_eq!(body["content"], "");
        assert_eq!(body["size"], 12);
        assert_eq!(body["truncated"], false);

        // Invalid UTF-8 without NUL → binary.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=raw.bin"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["kind"], "binary");
        assert_eq!(body["content"], "");
        assert_eq!(body["size"], 4);

        // Valid UTF-8 → text.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=text.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["kind"], "text");
        assert_eq!(body["content"], "plain text");
    }

    #[tokio::test]
    async fn rejects_path_traversal_absolute_and_encoded_paths() {
        let dir = TempDir::new("files-api-traversal");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("ok.txt"), "ok").unwrap();
        std::fs::write(dir.path().join("secret.txt"), "TOP SECRET").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        let rejected = [
            "..%2Fsecret.txt",
            "%2E%2E%2Fsecret.txt",
            "src%2F..%2F..%2Fsecret.txt",
            "%2Fetc%2Fpasswd",
            "..%5Csecret.txt",
            "C:%5CWindows",
            "C:%2FWindows",
        ];
        for raw in rejected {
            for endpoint in ["list", "read"] {
                let uri = format!("/api/files/{endpoint}?project_id={project_id}&path={raw}");
                let (status, body) = get_json(&app, &uri).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
                assert!(body["error"].is_string(), "{uri}: {body}");
                assert!(
                    !body.to_string().contains("TOP SECRET"),
                    "{uri} leaked secret: {body}"
                );
            }
        }

        // Double-encoded traversal is treated as a literal (non-existent) name: never escapes.
        let (status, body) = get_json(
            &app,
            &format!(
                "/api/files/read?project_id={project_id}&path=%252E%252E%252Fsecret.txt"
            ),
        )
        .await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(!body.to_string().contains("TOP SECRET"), "{body}");

        // Plain relative path to an existing file works as a control.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=ok.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["content"], "ok");

        // Missing paths and wrong target kinds.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}&path=missing"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}&path=ok.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("directory"), "{body}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_symlink_escape_and_allows_inside_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-symlink");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("readme.txt"), "inside").unwrap();

        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret2.txt"), "OUTSIDE SECRET").unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();
        symlink(outside.join("secret2.txt"), root.join("escape-file.txt")).unwrap();
        symlink(root.join("readme.txt"), root.join("inside-link.txt")).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}&path=escape-dir"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("escapes"), "{body}");

        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=escape-file.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("escapes"), "{body}");
        assert!(!body.to_string().contains("OUTSIDE SECRET"), "{body}");

        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=escape-dir/secret2.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("escapes"), "{body}");
        assert!(!body.to_string().contains("OUTSIDE SECRET"), "{body}");

        // Listing marks symlinks (lstat) without following them.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let entries = body["entries"].as_array().unwrap();
        let escape_dir = entries
            .iter()
            .find(|entry| entry["name"] == "escape-dir")
            .unwrap();
        assert_eq!(escape_dir["symlink"], true);
        assert_eq!(escape_dir["kind"], "file");
        let escape_file = entries
            .iter()
            .find(|entry| entry["name"] == "escape-file.txt")
            .unwrap();
        assert_eq!(escape_file["symlink"], true);
        let inside_link = entries
            .iter()
            .find(|entry| entry["name"] == "inside-link.txt")
            .unwrap();
        assert_eq!(inside_link["symlink"], true);

        // A symlink resolving inside the root is readable.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=inside-link.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["kind"], "text");
        assert_eq!(body["content"], "inside");
        assert_eq!(body["path"], "inside-link.txt");
        assert_eq!(body["name"], "inside-link.txt");
    }

    #[tokio::test]
    async fn missing_projects_roots_and_invalid_project_ids() {
        let dir = TempDir::new("files-api-errors");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("file.txt"), "x").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        for uri in [
            "/api/files/list?project_id=missing-project",
            "/api/files/read?project_id=missing-project&path=file.txt",
        ] {
            let (status, body) = get_json(&app, uri).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains("project not found"),
                "{uri}: {body}"
            );
        }
        for uri in [
            "/api/files/list?project_id=bad%20id",
            "/api/files/list?project_id=has.dot",
            "/api/files/read?project_id=bad%20id&path=file.txt",
        ] {
            let (status, body) = get_json(&app, uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains("invalid project id"),
                "{uri}: {body}"
            );
        }

        // Root directory deleted after the project was created → 404.
        let removed_root = dir.path().join("removed");
        std::fs::create_dir_all(&removed_root).unwrap();
        let removed_project = create_project(&app, "Removed", &removed_root).await;
        let removed_id = removed_project["id"].as_str().unwrap().to_string();
        std::fs::remove_dir_all(&removed_root).unwrap();
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={removed_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body["error"].as_str().unwrap().contains("project root"), "{body}");

        // Normal listing still works for the live project.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["entries"][0]["name"], "file.txt");

        // Deleting every project leaves no default project → omitted project_id is 404.
        let (status, list) = get_json(&app, "/api/projects").await;
        assert_eq!(status, StatusCode::OK, "{list}");
        for item in list["projects"].as_array().unwrap() {
            let id = item["id"].as_str().unwrap();
            let request = Request::builder()
                .method("DELETE")
                .uri(format!("/api/projects/{id}"))
                .body(Body::empty())
                .unwrap();
            let (status, body) = send(&app, request).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, body) = get_json(&app, "/api/files/list").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("default project"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn files_routes_coexist_with_sessions_blackboard_and_static_serving() {
        let dir = TempDir::new("files-api-routes");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("hello.txt"), "hi").unwrap();
        let static_dir = dir.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(
            static_dir.join("index.html"),
            "<html><body>oxsy-static</body></html>",
        )
        .unwrap();

        let state = test_state(&dir, Some(static_dir));
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        // Files endpoints work.
        let (status, body) =
            get_json(&app, &format!("/api/files/list?project_id={project_id}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["entries"][0]["name"], "hello.txt");

        // Existing session routes are not shadowed.
        let (status, sessions) = get_json(&app, "/api/sessions").await;
        assert_eq!(status, StatusCode::OK, "{sessions}");
        assert!(sessions["sessions"].is_array(), "{sessions}");
        let request = Request::builder()
            .method("POST")
            .uri(format!("/api/projects/{project_id}/sessions"))
            .body(Body::empty())
            .unwrap();
        let (status, created) = send(&app, request).await;
        assert_eq!(status, StatusCode::OK, "{created}");
        let session_id = created["id"].as_str().unwrap().to_string();
        let (status, detail) = get_json(&app, &format!("/api/sessions/{session_id}")).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["id"], session_id);
        let (status, board) =
            get_json(&app, &format!("/api/sessions/{session_id}/blackboard")).await;
        assert_eq!(status, StatusCode::OK, "{board}");
        assert_eq!(board["ok"], true);

        // Unknown /api/files/* path falls through to the JSON API 404 (not static HTML).
        let (status, body) = get_json(&app, "/api/files/unknown").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "not found");

        // Static frontend serving still works for non-API paths, including SPA fallback.
        let (status, content_type, text) = get_raw(&app, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            content_type.as_deref().unwrap_or("").starts_with("text/html"),
            "{content_type:?}"
        );
        assert!(text.contains("oxsy-static"), "{text}");
        let (status, _, text) = get_raw(&app, "/files").await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("oxsy-static"), "{text}");

        // Files endpoints still work after serving static assets.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=hello.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["content"], "hi");
    }

    #[tokio::test]
    async fn session_id_uses_effective_session_cwd() {
        let dir = TempDir::new("files-api-session");
        let project_root = dir.path().join("project");
        let session_root = dir.path().join("session-root");
        std::fs::create_dir_all(&project_root).unwrap();
        std::fs::create_dir_all(&session_root).unwrap();
        std::fs::write(project_root.join("project.txt"), "p").unwrap();
        std::fs::write(session_root.join("session.txt"), "session file").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &project_root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        let session_id = "files-session-1";
        let meta = crate::session_meta::SessionMeta::fresh(session_id, "t", session_root.to_string_lossy())
            .in_project(&project_id);
        crate::session_meta::save(&state.session_dir, &meta).unwrap();

        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?session_id={session_id}&project_id={project_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["root"],
            std::fs::canonicalize(&session_root).unwrap().display().to_string()
        );
        assert_eq!(body["project_id"], project_id);
        assert_eq!(body["project_name"], "Work");
        let names: Vec<&str> = body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["session.txt"], "session cwd wins over the project cwd: {body}");

        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?session_id={session_id}&path=session.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["content"], "session file");

        // Invalid session ids are rejected; a valid id without meta falls back to the
        // owning/default project cwd instead of exposing arbitrary paths.
        let (status, body) = get_json(&app, "/api/files/list?session_id=../evil").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = get_json(&app, "/api/files/list?session_id=no-such-session").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["root"],
            std::fs::canonicalize(dir.path()).unwrap().display().to_string()
        );
    }

    #[tokio::test]
    async fn blocks_sensitive_files_and_sensitive_directory_listing() {
        let dir = TempDir::new("files-api-sensitive");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::create_dir_all(root.join(".aws")).unwrap();
        std::fs::create_dir_all(root.join(".docker")).unwrap();
        std::fs::create_dir_all(root.join(".gnupg")).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        std::fs::write(root.join(".ssh").join("id_rsa"), "PRIVATE KEY").unwrap();
        std::fs::write(root.join(".aws").join("credentials"), "AKIA").unwrap();
        std::fs::write(root.join(".docker").join("config.json"), "{}").unwrap();
        std::fs::write(root.join(".gnupg").join("secring.gpg"), "gp").unwrap();
        std::fs::write(root.join(".netrc"), "machine x").unwrap();
        std::fs::write(root.join("sub").join("credentials.json"), "{}").unwrap();
        std::fs::write(root.join("sub").join("config.json"), "{}").unwrap();
        std::fs::write(root.join("ok.txt"), "fine").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        for path in [
            ".env",
            ".ssh/id_rsa",
            ".aws/credentials",
            ".docker/config.json",
            ".gnupg/secring.gpg",
            ".netrc",
            "sub/credentials.json",
            "sub/config.json",
        ] {
            let (status, body) = get_json(
                &app,
                &format!("/api/files/read?project_id={project_id}&path={path}"),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
            assert!(
                body["error"].as_str().unwrap_or("").contains("sensitive"),
                "{path}: {body}"
            );
            assert!(!body.to_string().contains("SECRET"), "{path}: {body}");
            assert!(!body.to_string().contains("PRIVATE KEY"), "{path}: {body}");
        }
        for path in [".ssh", ".aws", ".docker", ".gnupg", "sub"] {
            let uri = if path == "sub" {
                format!("/api/files/list?project_id={project_id}&path=sub")
            } else {
                format!("/api/files/list?project_id={project_id}&path={path}")
            };
            let (status, body) = get_json(&app, &uri).await;
            if path == "sub" {
                // A normal subdirectory stays listable (entries are only metadata, not content).
                assert_eq!(status, StatusCode::OK, "{body}");
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
                assert!(
                    body["error"].as_str().unwrap_or("").contains("sensitive"),
                    "{uri}: {body}"
                );
            }
        }

        // Root listing still works and plain files remain readable.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?project_id={project_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let names: Vec<&str> = body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&".env"), "names: {names:?}");
        let (status, body) = get_json(
            &app,
            &format!("/api/files/read?project_id={project_id}&path=ok.txt"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["content"], "fine");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blocks_inside_symlink_to_sensitive_file() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-sensitive-link");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh").join("id_rsa"), "PRIVATE KEY").unwrap();
        symlink(root.join(".env"), root.join("harmless.txt")).unwrap();
        symlink(
            root.join(".ssh").join("id_rsa"),
            root.join("not-a-key.txt"),
        )
        .unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        for path in ["harmless.txt", "not-a-key.txt"] {
            let (status, body) = get_json(
                &app,
                &format!("/api/files/read?project_id={project_id}&path={path}"),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
            assert!(
                body["error"].as_str().unwrap_or("").contains("sensitive"),
                "{path}: {body}"
            );
            assert!(!body.to_string().contains("SECRET"), "{path}: {body}");
            assert!(!body.to_string().contains("PRIVATE KEY"), "{path}: {body}");
        }
    }

    #[tokio::test]
    async fn session_id_and_project_id_conflict_is_rejected_with_400() {
        let dir = TempDir::new("files-api-project-conflict");
        let root_a = dir.path().join("a");
        let root_b = dir.path().join("b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::write(root_a.join("a.txt"), "a").unwrap();
        std::fs::write(root_b.join("b.txt"), "b").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project_a = create_project(&app, "A", &root_a).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let project_b = create_project(&app, "B", &root_b).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();

        let session_id = "conflict-session-1";
        let meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "t",
            root_a.to_string_lossy(),
        )
        .in_project(&project_a_id);
        crate::session_meta::save(&state.session_dir, &meta).unwrap();

        // Matching project_id keeps working.
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?session_id={session_id}&project_id={project_a_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Conflicting project_id → 400 instead of silently ignoring project_id.
        for uri in [
            format!("/api/files/list?session_id={session_id}&project_id={project_b_id}"),
            format!("/api/files/read?session_id={session_id}&project_id={project_b_id}&path=a.txt"),
        ] {
            let (status, body) = get_json(&app, &uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(
                body["error"].as_str().unwrap_or("").contains("conflict"),
                "{uri}: {body}"
            );
        }

        // A session without meta resolves to the default project; another project conflicts.
        let default_id = state.projects.default_project_id().unwrap();
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?session_id=no-meta-session&project_id={project_b_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap_or("").contains("conflict"), "{body}");
        let (status, body) = get_json(
            &app,
            &format!("/api/files/list?session_id=no-meta-session&project_id={default_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}
