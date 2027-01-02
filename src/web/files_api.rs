//! Project working-directory file endpoints (`/api/files/*`).
//!
//! Read endpoints:
//! * `GET /api/files/list?project_id=<id>&session_id=<id>&path=<relative>` — list one directory
//!   under the project's (or session's effective) `cwd` (root defaults to the default project
//!   when `project_id` is omitted/blank).
//! * `GET /api/files/read?project_id=<id>&session_id=<id>&path=<relative>&limit=<bytes>` — read a
//!   bounded prefix of a text file (binary files are flagged and returned with empty content).
//! * `GET /api/files/download?project_id=<id>&session_id=<id>&path=<relative>` — download a
//!   regular file as an attachment (`Content-Disposition: attachment; filename=...`); symlinks
//!   resolving outside the project root are rejected.
//!
//! Write endpoints:
//! * `POST /api/files/upload?project_id=<id>&session_id=<id>&path=<folder>` — `multipart/form-data`
//!   upload of one or more files into an existing folder relative to the root. Filenames must be
//!   plain basenames (no path separators); each file is limited to 100 MB; existing regular files
//!   with the same name are overwritten atomically. Per-file results are returned in `files`
//!   (`{name, ok, size?, path?, overwritten?, error?}`), with `ok` true only when every file
//!   succeeded. Invalid project/path/multipart requests return a JSON `{error}` (400/403/404).
//! * `POST /api/files/mkdir` — JSON body `{project_id?, session_id?, path}`; creates the folder
//!   (with missing parents). Existing targets return 409; the project root cannot be created or
//!   overwritten; escapes/sensitive paths are rejected.
//! * `POST /api/files/rename` — JSON body `{project_id?, session_id?, path, new_name}`; renames a
//!   file or directory inside its current parent folder. `new_name` must be a plain name (no path
//!   separators, `.`/`..` or control characters); an existing destination returns 409 naming it,
//!   the project root cannot be renamed, escaping symlinks/sensitive paths are rejected, and a
//!   successful rename emits a file-change notification. Response: `{ok, project_id,
//!   project_name, root, path: <new relative path>, name: <new_name>}`.
//! * `DELETE /api/files?project_id=<id>&session_id=<id>&path=<relative>&confirm=true` — delete a
//!   file or a directory recursively. `confirm=true` is mandatory (400 otherwise); the project
//!   root itself and anything outside it (including paths through escaping directory symlinks)
//!   cannot be deleted.
//!
//! Change notifications:
//! * `GET /api/files/events?project_id=<id>&session_id=<id>` — SSE stream. The first frame is
//!   `{"type":"hello", ...}`; afterwards file changes are emitted as
//!   `{"type":"files_changed","changes":[{"path":"...","change":"create"|"modify"|"delete"}],
//!   "total":N,"truncated":bool}`. Changes detected within a 500 ms window are merged into one
//!   message; at most 100 paths are listed (`total` carries the full count). Sources are upload /
//!   mkdir / delete API calls and the completion of the Agent `write`, `edit` and `bash` tools
//!   for sessions belonging to the project. Only relative paths are sent, never file content.
//!
//! Security: every requested `path` must be relative to the project root; `..`, absolute /
//! prefix components (including Windows drive letters and backslashes) are rejected, and the
//! canonicalized target (after resolving symlinks) must stay inside the canonical root. Uploaded
//! bytes are treated as untrusted data: they are stored as-is and never executed or parsed.
//! Error messages for the new endpoints name the offending path and the reason.

use super::WebState;
use super::api::json_error;
use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_stream::wrappers::ReceiverStream;

/// Default number of bytes returned by `GET /api/files/read`.
const DEFAULT_READ_LIMIT: usize = 262_144;
/// Minimum `limit` accepted (clamped) by `GET /api/files/read`.
const MIN_READ_LIMIT: usize = 1;
/// Maximum `limit` accepted (clamped) by `GET /api/files/read`.
const MAX_READ_LIMIT: usize = 1_048_576;

/// Routes owned by the file API (merged before `api`'s `/api/{*rest}` fallback).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/files/list", get(list_files))
        .route("/api/files/read", get(read_file))
        .route("/api/files/upload", post(upload_files))
        .route("/api/files/download", get(download_file))
        .route("/api/files/mkdir", post(make_dir))
        .route("/api/files/rename", post(rename_path))
        .route("/api/files", delete(delete_path))
        .route("/api/files/events", get(file_events))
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

fn short_path_for_error(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .take(160)
        .collect();
    if raw.chars().count() > 160 {
        format!("{cleaned}…")
    } else {
        cleaned
    }
}

/// Reject path segments that Windows Win32 would silently reinterpret (trailing spaces/dots
/// are stripped, reserved device names are mapped to devices), which could otherwise turn
/// `".. "` into `".."` and escape the project root.
fn validate_path_segment(segment: &str) -> Result<(), String> {
    if segment.ends_with(' ') || segment.ends_with('.') {
        return Err("path segments must not end with a space or `.`".to_string());
    }
    if is_windows_reserved_device_name(segment) {
        return Err(format!(
            "path segment `{segment}` is a reserved Windows device name"
        ));
    }
    Ok(())
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches(|ch| ch == ' ' || ch == '.');
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let is_com_or_lpt = |prefix: &str| {
        upper.strip_prefix(prefix).is_some_and(|rest| {
            rest.len() == 1 && matches!(rest.as_bytes()[0], b'1'..=b'9')
        })
    };
    is_com_or_lpt("COM") || is_com_or_lpt("LPT")
}

/// Normalize a user-supplied relative path to `/`-separated segments without `.`/empty parts.
fn normalize_rel_path(raw: &str) -> Result<String, String> {
    let shown = short_path_for_error(raw);
    if raw.contains('\0') {
        return Err(format!("invalid path \"{shown}\": contains a NUL byte"));
    }
    if raw.contains('\\') {
        return Err(format!(
            "invalid path \"{shown}\": backslashes are not allowed"
        ));
    }
    if raw.starts_with('/') {
        return Err(format!(
            "invalid path \"{shown}\": absolute paths are not allowed"
        ));
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".."
            || segment
                .trim_end_matches(|ch| ch == ' ' || ch == '.')
                .eq("..")
        {
            return Err(format!(
                "invalid path \"{shown}\": parent directory segments are not allowed"
            ));
        }
        if segments.is_empty() && looks_like_drive_prefix(segment) {
            return Err(format!(
                "invalid path \"{shown}\": absolute paths are not allowed"
            ));
        }
        validate_path_segment(segment)
            .map_err(|reason| format!("invalid path \"{shown}\": {reason}"))?;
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
            format!(
                "refusing to access sensitive path component `{segment}` in path `{rel}`"
            ),
        ));
    }
    if let Ok(relative_target) = target.strip_prefix(root) {
        for component in relative_target.components() {
            if let std::path::Component::Normal(part) = component {
                let name = part.to_string_lossy();
                if is_sensitive_component(&name) {
                    return Err(json_error(
                        StatusCode::FORBIDDEN,
                        format!(
                            "refusing to access sensitive path component `{name}` in path `{rel}`"
                        ),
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

/// Maximum size of a single uploaded file (100 MB).
const MAX_UPLOAD_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum total upload request body size (all parts + multipart framing).
const MAX_UPLOAD_TOTAL_BYTES: u64 = 500 * 1024 * 1024;
/// Maximum number of multipart parts accepted in one upload request.
const MAX_UPLOAD_PARTS: usize = 100;
/// Maximum length of an uploaded filename in bytes.
const MAX_UPLOAD_NAME_BYTES: usize = 255;
/// Maximum multipart part header block size.
const MAX_MULTIPART_HEADER_BYTES: usize = 32 * 1024;
/// Maximum multipart preamble (before the first boundary) size.
const MAX_MULTIPART_PREAMBLE_BYTES: usize = 64 * 1024;
/// Reserved prefix for temporary upload files (hidden from snapshots and rejected as names).
const UPLOAD_TEMP_PREFIX: &str = ".oxsy-upload-";
/// Window in which file changes are merged into one SSE message.
const FILE_EVENTS_DEBOUNCE_MS: u64 = 500;
/// Maximum number of paths listed in one `files_changed` SSE message.
const FILE_EVENTS_MAX_PATHS: usize = 100;
/// How often the SSE loop looks for newly created session slots.
const FILE_EVENTS_DISCOVERY_MS: u64 = 500;

fn query_map(uri: &axum::http::Uri) -> HashMap<String, String> {
    uri.query()
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default()
}

/// Map an IO error to a JSON response that names the path and the operation.
fn fs_error_for(rel: &str, err: &std::io::Error, missing_prefix: &str) -> Response {
    match err.kind() {
        std::io::ErrorKind::NotFound => {
            json_error(StatusCode::NOT_FOUND, format!("{missing_prefix}: {rel}"))
        }
        std::io::ErrorKind::PermissionDenied => {
            json_error(StatusCode::FORBIDDEN, format!("permission denied: {rel}"))
        }
        _ => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("filesystem error for `{rel}`: {err}"),
        ),
    }
}

/// Resolve an existing directory under `root`, keeping the canonical target inside `root`.
fn resolve_existing_dir(root: &Path, rel: &str) -> Result<PathBuf, Response> {
    let candidate = join_rel_path(root, rel);
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|err| fs_error_for(rel, &err, "folder not found"))?;
    if !canonical.starts_with(root) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path escapes the project root: {rel}"),
        ));
    }
    let metadata = std::fs::metadata(&canonical)
        .map_err(|err| fs_error_for(rel, &err, "folder not found"))?;
    if !metadata.is_dir() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path is not a directory: {rel}"),
        ));
    }
    Ok(canonical)
}

/// Resolve an existing file under `root`, rejecting symlink escapes.
fn resolve_existing_file(root: &Path, rel: &str) -> Result<PathBuf, Response> {
    let candidate = join_rel_path(root, rel);
    let canonical =
        std::fs::canonicalize(&candidate).map_err(|err| fs_error_for(rel, &err, "path not found"))?;
    if !canonical.starts_with(root) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path escapes the project root: {rel}"),
        ));
    }
    Ok(canonical)
}

#[derive(Debug, Serialize)]
struct UploadFileResult {
    name: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overwritten: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl UploadFileResult {
    fn success(name: String, path: String, size: u64, overwritten: bool) -> Self {
        Self {
            name,
            ok: true,
            size: Some(size),
            path: Some(path),
            overwritten: Some(overwritten),
            error: None,
        }
    }

    fn failure(name: String, error: String) -> Self {
        Self {
            name,
            ok: false,
            size: None,
            path: None,
            overwritten: None,
            error: Some(error),
        }
    }
}

/// Parse the `boundary` parameter of a `multipart/form-data` content type.
fn parse_multipart_boundary(content_type: &str) -> Result<String, String> {
    let mut pieces = content_type.split(';');
    let mime = pieces.next().unwrap_or("").trim();
    if !mime.eq_ignore_ascii_case("multipart/form-data") {
        return Err("content-type must be multipart/form-data".to_string());
    }
    for piece in pieces {
        let piece = piece.trim();
        let Some((key, value)) = piece.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let mut value = value.trim();
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            value = &value[1..value.len() - 1];
        }
        if value.is_empty()
            || value.len() > 200
            || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        {
            return Err("invalid multipart boundary".to_string());
        }
        return Ok(value.to_string());
    }
    Err("multipart boundary is missing".to_string())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn validate_upload_filename(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("filename is empty".to_string());
    }
    if name == "." || name == ".." {
        return Err("filename must not be `.` or `..`".to_string());
    }
    if name.len() > MAX_UPLOAD_NAME_BYTES {
        return Err(format!(
            "filename is longer than {MAX_UPLOAD_NAME_BYTES} bytes"
        ));
    }
    if name.contains('/') || name.contains('\\') {
        return Err("filename must not contain path separators".to_string());
    }
    if name.chars().any(|ch| ch.is_control()) {
        return Err("filename must not contain control characters".to_string());
    }
    if name.contains(':') {
        return Err("filename must not contain `:`".to_string());
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err("filename must not end with a space or `.`".to_string());
    }
    if is_windows_reserved_device_name(name) {
        return Err(format!(
            "filename must not use reserved Windows device name `{name}`"
        ));
    }
    if name.starts_with(UPLOAD_TEMP_PREFIX) {
        return Err("filename uses a reserved prefix".to_string());
    }
    if is_sensitive_component(name) {
        return Err("sensitive filename is not allowed".to_string());
    }
    Ok(())
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_bytes(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_val(bytes[index + 1])?;
            let low = hex_val(bytes[index + 2])?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Some(out)
}

fn decode_rfc5987(raw: &str) -> Option<String> {
    let mut parts = raw.splitn(3, '\'');
    let charset = parts.next()?;
    let _language = parts.next()?;
    let encoded = parts.next()?;
    if !charset.eq_ignore_ascii_case("utf-8") && !charset.eq_ignore_ascii_case("utf8") {
        return None;
    }
    let bytes = percent_decode_bytes(encoded)?;
    String::from_utf8(bytes).ok()
}

/// Parse `form-data; name="file"; filename="a.txt"` (including quoted values and `filename*=`).
fn parse_content_disposition(value: &str) -> (String, HashMap<String, String>) {
    let mut chars = value.chars().peekable();
    let mut kind = String::new();
    while let Some(&ch) = chars.peek() {
        if ch == ';' {
            chars.next();
            break;
        }
        kind.push(ch);
        chars.next();
    }
    let kind = kind.trim().to_string();
    let mut params: HashMap<String, String> = HashMap::new();
    loop {
        while let Some(&ch) = chars.peek() {
            if ch == ';' || ch.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(&ch) = chars.peek() {
            if ch == '=' || ch == ';' {
                break;
            }
            key.push(ch);
            chars.next();
        }
        if chars.peek() == Some(&';') {
            chars.next();
            continue;
        }
        if chars.peek() != Some(&'=') {
            continue;
        }
        chars.next();
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        let mut val = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(ch) = chars.next() {
                match ch {
                    '"' => break,
                    '\\' => {
                        if let Some(next) = chars.next() {
                            val.push(next);
                        }
                    }
                    other => val.push(other),
                }
            }
        } else {
            while let Some(&ch) = chars.peek() {
                if ch == ';' {
                    break;
                }
                val.push(ch);
                chars.next();
            }
        }
        let key = key.trim().to_ascii_lowercase();
        if let Some(stripped) = key.strip_suffix('*') {
            if let Some(decoded) = decode_rfc5987(&val) {
                params.insert(stripped.to_string(), decoded);
            }
        } else if !key.is_empty() {
            params.entry(key).or_insert(val);
        }
        if chars.peek() == Some(&';') {
            chars.next();
        }
    }
    (kind, params)
}

struct FinalizedUpload {
    target: PathBuf,
    backup: Option<PathBuf>,
}

#[derive(Default)]
struct TempCleanup {
    paths: Vec<PathBuf>,
    finalized: Vec<FinalizedUpload>,
    committed: bool,
}

impl TempCleanup {
    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn release(&mut self, path: &Path) {
        self.paths.retain(|tracked| tracked != path);
    }

    fn record_finalized(&mut self, target: PathBuf, backup: Option<PathBuf>) {
        self.finalized.push(FinalizedUpload { target, backup });
    }

    /// Parsing completed: drop overwritten-file backups and keep the new targets.
    fn commit(&mut self) {
        for item in self.finalized.drain(..) {
            if let Some(backup) = item.backup {
                let _ = std::fs::remove_file(backup);
            }
        }
        self.committed = true;
    }
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if !self.committed {
            // Roll back files finalized earlier in this request (malformed/oversized/too many
            // parts) and restore any overwritten originals from their backups.
            for item in self.finalized.drain(..).rev() {
                let _ = std::fs::remove_file(&item.target);
                if let Some(backup) = item.backup {
                    let _ = std::fs::rename(&backup, &item.target);
                }
            }
        }
        for path in self.paths.drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct ActiveFilePart {
    name: String,
    target_rel: String,
    temp_path: PathBuf,
    file: Option<tokio::fs::File>,
    size: u64,
    over_limit: bool,
    write_error: Option<String>,
    failed: Option<String>,
}

enum ActivePart {
    Ignore,
    File(ActiveFilePart),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MultipartState {
    Preamble,
    AfterBoundary,
    Headers,
    Body,
}

fn open_upload_part(
    headers_block: &[u8],
    folder: &Path,
    folder_rel: &str,
    cleanup: &mut TempCleanup,
) -> Result<ActivePart, String> {
    let text = String::from_utf8_lossy(headers_block);
    let mut disposition = None;
    for line in text.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-disposition") {
                disposition = Some(value.trim().to_string());
            }
        }
    }
    let Some(disposition) = disposition else {
        return Ok(ActivePart::Ignore);
    };
    let (kind, params) = parse_content_disposition(&disposition);
    if !kind.eq_ignore_ascii_case("form-data") {
        return Ok(ActivePart::Ignore);
    }
    let Some(raw_name) = params.get("filename") else {
        return Ok(ActivePart::Ignore);
    };
    if raw_name.is_empty() {
        return Ok(ActivePart::Ignore);
    }
    let target_rel = if folder_rel.is_empty() {
        raw_name.clone()
    } else {
        format!("{folder_rel}/{raw_name}")
    };
    if let Err(reason) = validate_upload_filename(raw_name) {
        return Ok(ActivePart::File(ActiveFilePart {
            name: raw_name.clone(),
            target_rel,
            temp_path: PathBuf::new(),
            file: None,
            size: 0,
            over_limit: false,
            write_error: None,
            failed: Some(format!("invalid filename \"{raw_name}\": {reason}")),
        }));
    }
    let temp_path = folder.join(format!(
        "{UPLOAD_TEMP_PREFIX}{}.part",
        uuid::Uuid::new_v4()
    ));
    let file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
    {
        Ok(file) => tokio::fs::File::from_std(file),
        Err(err) => {
            return Err(format!(
                "cannot create upload temp file in `{folder_rel}`: {err}"
            ));
        }
    };
    cleanup.track(temp_path.clone());
    Ok(ActivePart::File(ActiveFilePart {
        name: raw_name.clone(),
        target_rel,
        temp_path,
        file: Some(file),
        size: 0,
        over_limit: false,
        write_error: None,
        failed: None,
    }))
}

async fn write_upload_part(part: &mut ActiveFilePart, data: &[u8], max_file_bytes: u64) {
    if part.failed.is_some() || part.over_limit || part.write_error.is_some() {
        return;
    }
    if data.is_empty() {
        return;
    }
    let new_size = part.size.saturating_add(data.len() as u64);
    if new_size > max_file_bytes {
        part.over_limit = true;
        if let Some(mut file) = part.file.take() {
            let _ = file.flush().await;
            drop(file);
        }
        return;
    }
    let Some(file) = part.file.as_mut() else {
        return;
    };
    match file.write_all(data).await {
        Ok(()) => part.size = new_size,
        Err(err) => part.write_error = Some(err.to_string()),
    }
}

async fn finalize_upload_part(
    mut part: ActiveFilePart,
    root: &Path,
    folder: &Path,
    max_file_bytes: u64,
    cleanup: &mut TempCleanup,
) -> UploadFileResult {
    if let Some(error) = part.failed.take() {
        if !part.temp_path.as_os_str().is_empty() {
            let _ = tokio::fs::remove_file(&part.temp_path).await;
            cleanup.release(&part.temp_path);
        }
        return UploadFileResult::failure(part.name, error);
    }
    if let Some(mut file) = part.file.take() {
        if let Err(err) = file.flush().await {
            if part.write_error.is_none() {
                part.write_error = Some(err.to_string());
            }
        }
        drop(file);
    }
    if part.over_limit {
        let _ = tokio::fs::remove_file(&part.temp_path).await;
        cleanup.release(&part.temp_path);
        return UploadFileResult::failure(
            part.name,
            format!("file exceeds the {max_file_bytes} byte limit"),
        );
    }
    if let Some(error) = part.write_error {
        let _ = tokio::fs::remove_file(&part.temp_path).await;
        cleanup.release(&part.temp_path);
        return UploadFileResult::failure(part.name, format!("failed to write upload: {error}"));
    }
    let target_path = folder.join(&part.name);
    if !target_path.starts_with(root) || target_path.parent() != Some(folder) {
        let _ = tokio::fs::remove_file(&part.temp_path).await;
        cleanup.release(&part.temp_path);
        return UploadFileResult::failure(
            part.name,
            format!("path escapes the project root: {}", part.target_rel),
        );
    }
    let mut overwritten = false;
    match std::fs::symlink_metadata(&target_path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                let _ = tokio::fs::remove_file(&part.temp_path).await;
                cleanup.release(&part.temp_path);
                return UploadFileResult::failure(
                    part.name,
                    format!("target is a symlink: {}", part.target_rel),
                );
            }
            if metadata.is_dir() {
                let _ = tokio::fs::remove_file(&part.temp_path).await;
                cleanup.release(&part.temp_path);
                return UploadFileResult::failure(
                    part.name,
                    format!("target is a directory: {}", part.target_rel),
                );
            }
            if !metadata.is_file() {
                let _ = tokio::fs::remove_file(&part.temp_path).await;
                cleanup.release(&part.temp_path);
                return UploadFileResult::failure(
                    part.name,
                    format!("target is not a regular file: {}", part.target_rel),
                );
            }
            overwritten = true;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            let _ = tokio::fs::remove_file(&part.temp_path).await;
            cleanup.release(&part.temp_path);
            return UploadFileResult::failure(
                part.name,
                format!("cannot inspect target {}: {err}", part.target_rel),
            );
        }
    }
    let backup_path = if overwritten {
        let backup = folder.join(format!(
            "{UPLOAD_TEMP_PREFIX}{}.bak",
            uuid::Uuid::new_v4()
        ));
        match std::fs::rename(&target_path, &backup) {
            Ok(()) => Some(backup),
            Err(err) => {
                let _ = tokio::fs::remove_file(&part.temp_path).await;
                cleanup.release(&part.temp_path);
                return UploadFileResult::failure(
                    part.name,
                    format!("failed to save {}: {err}", part.target_rel),
                );
            }
        }
    } else {
        None
    };
    match tokio::fs::rename(&part.temp_path, &target_path).await {
        Ok(()) => {}
        Err(first_err) => {
            if let Some(backup) = backup_path {
                let _ = std::fs::rename(&backup, &target_path);
            }
            let _ = tokio::fs::remove_file(&part.temp_path).await;
            cleanup.release(&part.temp_path);
            return UploadFileResult::failure(
                part.name,
                format!("failed to save {}: {first_err}", part.target_rel),
            );
        }
    }
    cleanup.release(&part.temp_path);
    cleanup.record_finalized(target_path, backup_path);
    UploadFileResult::success(part.name, part.target_rel, part.size, overwritten)
}

async fn parse_multipart_files(
    body: Body,
    boundary: &str,
    root: &Path,
    folder: &Path,
    folder_rel: &str,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_parts: usize,
) -> Result<Vec<UploadFileResult>, Response> {
    let first_delim = format!("--{boundary}").into_bytes();
    let inner_delim = format!("\r\n--{boundary}").into_bytes();
    let mut stream = body.into_data_stream();
    let mut buf: Vec<u8> = Vec::new();
    let mut state = MultipartState::Preamble;
    let mut cleanup = TempCleanup::default();
    let mut results: Vec<UploadFileResult> = Vec::new();
    let mut active: Option<ActivePart> = None;
    let mut done = false;
    let mut total_bytes: u64 = 0;
    let mut part_count: usize = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(err) => {
                return Err(json_error(
                    StatusCode::BAD_REQUEST,
                    format!("failed to read upload body: {err}"),
                ));
            }
        };
        if done {
            break;
        }
        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
        if total_bytes > max_total_bytes {
            return Err(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("request body exceeds the {max_total_bytes} byte limit"),
            ));
        }
        buf.extend_from_slice(&chunk);
        loop {
            match state {
                MultipartState::Preamble => {
                    let Some(pos) = find_bytes(&buf, &first_delim) else {
                        if buf.len() > MAX_MULTIPART_PREAMBLE_BYTES + first_delim.len() {
                            return Err(json_error(
                                StatusCode::BAD_REQUEST,
                                "malformed multipart body: boundary not found",
                            ));
                        }
                        break;
                    };
                    buf.drain(..pos + first_delim.len());
                    state = MultipartState::AfterBoundary;
                }
                MultipartState::AfterBoundary => {
                    if buf.len() < 2 {
                        break;
                    }
                    if buf[0] == b'-' && buf[1] == b'-' {
                        buf.drain(..2);
                        done = true;
                        break;
                    }
                    if buf[0] == b'\r' && buf[1] == b'\n' {
                        buf.drain(..2);
                        state = MultipartState::Headers;
                        continue;
                    }
                    return Err(json_error(
                        StatusCode::BAD_REQUEST,
                        "malformed multipart body: invalid boundary suffix",
                    ));
                }
                MultipartState::Headers => {
                    let Some(pos) = find_bytes(&buf, b"\r\n\r\n") else {
                        if buf.len() > MAX_MULTIPART_HEADER_BYTES + 4 {
                            return Err(json_error(
                                StatusCode::BAD_REQUEST,
                                "malformed multipart body: part headers too large",
                            ));
                        }
                        break;
                    };
                    part_count += 1;
                    if part_count > max_parts {
                        return Err(json_error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!("multipart body exceeds the {max_parts} part limit"),
                        ));
                    }
                    let header_block: Vec<u8> = buf[..pos].to_vec();
                    buf.drain(..pos + 4);
                    active = Some(match open_upload_part(&header_block, folder, folder_rel, &mut cleanup) {
                        Ok(part) => part,
                        Err(message) => {
                            return Err(json_error(StatusCode::INTERNAL_SERVER_ERROR, message));
                        }
                    });
                    state = MultipartState::Body;
                }
                MultipartState::Body => {
                    let Some(pos) = find_bytes(&buf, &inner_delim) else {
                        let keep = inner_delim.len().saturating_sub(1);
                        if buf.len() > keep {
                            let write_len = buf.len() - keep;
                            let data: Vec<u8> = buf[..write_len].to_vec();
                            buf.drain(..write_len);
                            if let Some(ActivePart::File(part)) = active.as_mut() {
                                write_upload_part(part, &data, max_file_bytes).await;
                            }
                        }
                        break;
                    };
                    let data: Vec<u8> = buf[..pos].to_vec();
                    buf.drain(..pos + inner_delim.len());
                    if let Some(part) = active.take()
                        && let ActivePart::File(mut file_part) = part
                    {
                        write_upload_part(&mut file_part, &data, max_file_bytes).await;
                        let result =
                            finalize_upload_part(file_part, root, folder, max_file_bytes, &mut cleanup)
                                .await;
                        results.push(result);
                    }
                    state = MultipartState::AfterBoundary;
                }
            }
        }
        if done {
            break;
        }
    }
    if !done {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "malformed multipart body: missing closing boundary",
        ));
    }
    if results.is_empty() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "multipart upload contains no file part",
        ));
    }
    cleanup.commit();
    Ok(results)
}

async fn upload_files(State(state): State<Arc<WebState>>, request: Request) -> Response {
    upload_files_with_limit(state, request, MAX_UPLOAD_FILE_BYTES).await
}

async fn upload_files_with_limit(
    state: Arc<WebState>,
    request: Request,
    max_file_bytes: u64,
) -> Response {
    upload_files_with_limits(
        state,
        request,
        max_file_bytes,
        MAX_UPLOAD_TOTAL_BYTES,
        MAX_UPLOAD_PARTS,
    )
    .await
}

async fn upload_files_with_limits(
    state: Arc<WebState>,
    request: Request,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_parts: usize,
) -> Response {
    let declared_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    if declared_length.is_some_and(|len| len > max_total_bytes) {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("request body exceeds the {max_total_bytes} byte limit"),
        );
    }
    let query = query_map(request.uri());
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let boundary = match parse_multipart_boundary(&content_type) {
        Ok(boundary) => boundary,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    let (root, project_id, project_name) = match resolve_file_root(&state, &query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let folder_rel =
        match normalize_rel_path(query.get("path").map(String::as_str).unwrap_or("")) {
            Ok(rel) => rel,
            Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
        };
    let folder = match resolve_existing_dir(&root, &folder_rel) {
        Ok(folder) => folder,
        Err(response) => return response,
    };
    if let Err(response) = check_not_sensitive(&root, &folder, &folder_rel) {
        return response;
    }
    let files = match parse_multipart_files(
        request.into_body(),
        &boundary,
        &root,
        &folder,
        &folder_rel,
        max_file_bytes,
        max_total_bytes,
        max_parts,
    )
    .await
    {
        Ok(files) => files,
        Err(response) => return response,
    };
    let uploaded = files.iter().filter(|item| item.ok).count();
    let failed = files.len().saturating_sub(uploaded);
    if uploaded > 0 {
        notify_root_changed(&root);
    }
    Json(json!({
        "ok": failed == 0,
        "project_id": project_id,
        "project_name": project_name,
        "root": root.to_string_lossy(),
        "path": folder_rel,
        "uploaded": uploaded,
        "failed": failed,
        "files": files,
    }))
    .into_response()
}

fn ascii_header_filename(filename: &str) -> String {
    let cleaned: String = filename
        .chars()
        .filter(|ch| !ch.is_control())
        .map(|ch| {
            if ch.is_ascii() && ch != '"' && ch != '\\' && ch != ';' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

fn percent_encode_filename(filename: &str) -> String {
    let mut out = String::new();
    for byte in filename.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn format_content_disposition(filename: &str) -> String {
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii_header_filename(filename),
        percent_encode_filename(filename)
    )
}

fn prepare_download(
    state: &WebState,
    query: &HashMap<String, String>,
) -> Result<(PathBuf, String, u64), Response> {
    let (root, _project_id, _project_name) = resolve_file_root(state, query)?;
    let rel = normalize_rel_path(query.get("path").map(String::as_str).unwrap_or(""))
        .map_err(|message| json_error(StatusCode::BAD_REQUEST, message))?;
    if rel.is_empty() {
        return Err(json_error(StatusCode::BAD_REQUEST, "path is required"));
    }
    let target = resolve_existing_file(&root, &rel)?;
    check_not_sensitive(&root, &target, &rel)?;
    let metadata =
        std::fs::metadata(&target).map_err(|err| fs_error_for(&rel, &err, "path not found"))?;
    if metadata.is_dir() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path is a directory, not a file: {rel}"),
        ));
    }
    if !metadata.is_file() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path is not a regular file: {rel}"),
        ));
    }
    let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_string();
    Ok((target, name, metadata.len()))
}

async fn download_file(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let prepared = tokio::task::spawn_blocking(move || prepare_download(&state, &query)).await;
    let (path, name, size) = match prepared {
        Ok(Ok(value)) => value,
        Ok(Err(response)) => return response,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("filesystem task failed: {err}"),
            );
        }
    };
    let file = match tokio::fs::File::open(&path).await {
        Ok(file) => file,
        Err(err) => {
            return json_error(
                StatusCode::NOT_FOUND,
                format!("file not readable: {name}: {err}"),
            );
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format_content_disposition(&name))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&size.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        axum::http::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    let stream = futures_util::stream::unfold(file, |mut file| async move {
        let mut buffer = vec![0u8; 64 * 1024];
        match file.read(&mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buffer)), file))
            }
            Err(err) => Some((Err(err), file)),
        }
    });
    (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
}

#[derive(Debug, Deserialize)]
struct PathBody {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    new_name: Option<String>,
}

fn query_from_path_body(body: &PathBody) -> HashMap<String, String> {
    let mut query = HashMap::new();
    if let Some(value) = body.project_id.as_deref() {
        query.insert("project_id".to_string(), value.to_string());
    }
    if let Some(value) = body.session_id.as_deref() {
        query.insert("session_id".to_string(), value.to_string());
    }
    if let Some(value) = body.path.as_deref() {
        query.insert("path".to_string(), value.to_string());
    }
    query
}

fn create_directory(root: &Path, rel: &str) -> Result<(), Response> {
    let segments: Vec<&str> = rel.split('/').filter(|segment| !segment.is_empty()).collect();
    if segments.is_empty() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "path must not be the project root",
        ));
    }
    if let Some(segment) = segments
        .iter()
        .find(|segment| is_sensitive_component(segment))
    {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            format!("refusing to access sensitive path component `{segment}` in path `{rel}`"),
        ));
    }
    for segment in &segments {
        if let Err(reason) = validate_path_segment(segment) {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid path: {reason}"),
            ));
        }
    }
    let mut current = root.to_path_buf();
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        let is_last = index + 1 == segments.len();
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                let file_type = metadata.file_type();
                if file_type.is_symlink() {
                    let canonical = std::fs::canonicalize(&current)
                        .map_err(|err| fs_error_for(rel, &err, "path not found"))?;
                    if !canonical.starts_with(root) {
                        return Err(json_error(
                            StatusCode::BAD_REQUEST,
                            format!("path escapes the project root: {rel}"),
                        ));
                    }
                    check_not_sensitive(root, &canonical, rel)?;
                    if is_last {
                        return Err(json_error(
                            StatusCode::CONFLICT,
                            format!("path already exists: {rel}"),
                        ));
                    }
                    let canonical_metadata = std::fs::metadata(&canonical)
                        .map_err(|err| fs_error_for(rel, &err, "path not found"))?;
                    if !canonical_metadata.is_dir() {
                        return Err(json_error(
                            StatusCode::CONFLICT,
                            format!(
                                "path is not a directory: {}",
                                segments[..=index].join("/")
                            ),
                        ));
                    }
                } else if is_last {
                    return Err(json_error(
                        StatusCode::CONFLICT,
                        format!("path already exists: {rel}"),
                    ));
                } else if !metadata.is_dir() {
                    return Err(json_error(
                        StatusCode::CONFLICT,
                        format!("path is not a directory: {}", segments[..=index].join("/")),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Verify the already-existing parent resolves inside the project root before
                // creating this level (never call create_dir_all on an unverified path).
                let parent = current.parent().ok_or_else(|| {
                    json_error(StatusCode::BAD_REQUEST, "path must not be the project root")
                })?;
                let canonical_parent = std::fs::canonicalize(parent)
                    .map_err(|err| fs_error_for(rel, &err, "cannot access path"))?;
                if !canonical_parent.starts_with(root) {
                    return Err(json_error(
                        StatusCode::BAD_REQUEST,
                        format!("path escapes the project root: {rel}"),
                    ));
                }
                check_not_sensitive(root, &canonical_parent, rel)?;
                match std::fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let metadata = std::fs::symlink_metadata(&current)
                            .map_err(|err| fs_error_for(rel, &err, "cannot access path"))?;
                        if is_last {
                            return Err(json_error(
                                StatusCode::CONFLICT,
                                format!("path already exists: {rel}"),
                            ));
                        }
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            return Err(json_error(
                                StatusCode::CONFLICT,
                                format!(
                                    "path is not a directory: {}",
                                    segments[..=index].join("/")
                                ),
                            ));
                        }
                        continue;
                    }
                    Err(err) => return Err(fs_error_for(rel, &err, "cannot create directory")),
                }
                let canonical = std::fs::canonicalize(&current)
                    .map_err(|err| fs_error_for(rel, &err, "cannot create directory"))?;
                if !canonical.starts_with(root) {
                    return Err(json_error(
                        StatusCode::BAD_REQUEST,
                        format!("path escapes the project root: {rel}"),
                    ));
                }
                check_not_sensitive(root, &canonical, rel)?;
                if is_last {
                    return Ok(());
                }
            }
            Err(err) => return Err(fs_error_for(rel, &err, "cannot access path")),
        }
    }
    Err(json_error(
        StatusCode::CONFLICT,
        format!("path already exists: {rel}"),
    ))
}

async fn make_dir(State(state): State<Arc<WebState>>, request: Request) -> Response {
    let body = match axum::body::to_bytes(request.into_body(), 64 * 1024).await {
        Ok(body) => body,
        Err(err) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("failed to read request body: {err}"),
            );
        }
    };
    let parsed: PathBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
        }
    };
    let query = query_from_path_body(&parsed);
    let (root, project_id, project_name) = match resolve_file_root(&state, &query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let raw_path = parsed.path.as_deref().unwrap_or("");
    let rel = match normalize_rel_path(raw_path) {
        Ok(rel) => rel,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    if rel.is_empty() {
        let message = if raw_path.trim().is_empty() {
            "path is required"
        } else {
            "path must not be the project root"
        };
        return json_error(StatusCode::BAD_REQUEST, message);
    }
    let root_for_task = root.clone();
    let rel_for_task = rel.clone();
    let created =
        tokio::task::spawn_blocking(move || create_directory(&root_for_task, &rel_for_task)).await;
    match created {
        Ok(Ok(())) => {}
        Ok(Err(response)) => return response,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("filesystem task failed: {err}"),
            );
        }
    }
    notify_root_changed(&root);
    let name = rel.rsplit('/').next().unwrap_or(rel.as_str()).to_string();
    Json(json!({
        "ok": true,
        "project_id": project_id,
        "project_name": project_name,
        "root": root.to_string_lossy(),
        "path": rel,
        "name": name,
    }))
    .into_response()
}

fn validate_rename_name(name: &str) -> Result<(), Response> {
    let shown = short_path_for_error(name);
    if name.is_empty() {
        return Err(json_error(StatusCode::BAD_REQUEST, "new_name is required"));
    }
    if name == "." || name == ".." {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": must not be `.` or `..`"),
        ));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": must not contain path separators"),
        ));
    }
    if name.chars().any(|ch| ch.is_control()) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": must not contain control characters"),
        ));
    }
    if name.len() > MAX_UPLOAD_NAME_BYTES {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": longer than {MAX_UPLOAD_NAME_BYTES} bytes"),
        ));
    }
    if name.contains(':') {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": must not contain `:`"),
        ));
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": must not end with a space or `.`"),
        ));
    }
    if is_windows_reserved_device_name(name) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": must not use a reserved Windows device name"),
        ));
    }
    if name.starts_with(UPLOAD_TEMP_PREFIX) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid new_name \"{shown}\": uses a reserved prefix"),
        ));
    }
    if is_sensitive_component(name) {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            format!("refusing to access sensitive path component `{name}` in new_name"),
        ));
    }
    Ok(())
}

/// Rename a file or directory within its current parent directory.
/// Returns the new path relative to `root`.
fn rename_target(root: &Path, rel: &str, new_name: &str) -> Result<String, Response> {
    let segments: Vec<&str> = rel.split('/').filter(|segment| !segment.is_empty()).collect();
    let Some((old_name, parent_segments)) = segments.split_last() else {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "cannot rename the project root",
        ));
    };
    if let Some(segment) = segments
        .iter()
        .find(|segment| is_sensitive_component(segment))
    {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            format!("refusing to access sensitive path component `{segment}` in path `{rel}`"),
        ));
    }
    let parent_rel = parent_segments.join("/");
    let parent = if parent_rel.is_empty() {
        root.to_path_buf()
    } else {
        let candidate = join_rel_path(root, &parent_rel);
        let canonical = match std::fs::canonicalize(&candidate) {
            Ok(canonical) => canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    format!("path not found: {rel}"),
                ));
            }
            Err(err) => return Err(fs_error_for(rel, &err, "path not accessible")),
        };
        if !canonical.starts_with(root) {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("path escapes the project root: {rel}"),
            ));
        }
        let metadata = std::fs::metadata(&canonical)
            .map_err(|err| fs_error_for(rel, &err, "path not found"))?;
        if !metadata.is_dir() {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("path is not a directory: {parent_rel}"),
            ));
        }
        canonical
    };
    let source = parent.join(old_name);
    match std::fs::symlink_metadata(&source) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                format!("path not found: {rel}"),
            ));
        }
        Err(err) => return Err(fs_error_for(rel, &err, "path not accessible")),
    }
    // A symlink resolving outside the project root is rejected (its target is outside the
    // boundary); links resolving inside the root are renamed as links within this folder.
    let canonical_source = std::fs::canonicalize(&source)
        .map_err(|err| fs_error_for(rel, &err, "path not found"))?;
    if !canonical_source.starts_with(root) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path escapes the project root: {rel}"),
        ));
    }
    check_not_sensitive(root, &canonical_source, rel)?;
    let new_rel = if parent_rel.is_empty() {
        new_name.to_string()
    } else {
        format!("{parent_rel}/{new_name}")
    };
    let destination = parent.join(new_name);
    if !destination.starts_with(root) || destination.parent() != Some(parent.as_path()) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path escapes the project root: {new_rel}"),
        ));
    }
    match std::fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(json_error(
                StatusCode::CONFLICT,
                format!("path already exists: {new_rel}"),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(fs_error_for(&new_rel, &err, "path not accessible")),
    }
    std::fs::rename(&source, &destination).map_err(|err| fs_error_for(rel, &err, "cannot rename"))?;
    Ok(new_rel)
}

async fn rename_path(State(state): State<Arc<WebState>>, request: Request) -> Response {
    let body = match axum::body::to_bytes(request.into_body(), 64 * 1024).await {
        Ok(body) => body,
        Err(err) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("failed to read request body: {err}"),
            );
        }
    };
    let parsed: PathBody = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
        }
    };
    let query = query_from_path_body(&parsed);
    let (root, project_id, project_name) = match resolve_file_root(&state, &query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let raw_path = parsed.path.as_deref().unwrap_or("");
    if raw_path.trim().is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "path is required; the project root cannot be renamed",
        );
    }
    let rel = match normalize_rel_path(raw_path) {
        Ok(rel) => rel,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    if rel.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "cannot rename the project root");
    }
    let new_name = parsed.new_name.as_deref().unwrap_or("");
    if let Err(response) = validate_rename_name(new_name) {
        return response;
    }
    let root_for_task = root.clone();
    let rel_for_task = rel.clone();
    let new_name_for_task = new_name.to_string();
    let renamed = tokio::task::spawn_blocking(move || {
        rename_target(&root_for_task, &rel_for_task, &new_name_for_task)
    })
    .await;
    let new_rel = match renamed {
        Ok(Ok(new_rel)) => new_rel,
        Ok(Err(response)) => return response,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("filesystem task failed: {err}"),
            );
        }
    };
    notify_root_changed(&root);
    Json(json!({
        "ok": true,
        "project_id": project_id,
        "project_name": project_name,
        "root": root.to_string_lossy(),
        "path": new_rel,
        "name": new_name,
    }))
    .into_response()
}

fn delete_target(root: &Path, rel: &str) -> Result<&'static str, Response> {
    let segments: Vec<&str> = rel.split('/').filter(|segment| !segment.is_empty()).collect();
    let Some((name, parent_segments)) = segments.split_last() else {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "cannot delete the project root",
        ));
    };
    if let Some(segment) = segments
        .iter()
        .find(|segment| is_sensitive_component(segment))
    {
        return Err(json_error(
            StatusCode::FORBIDDEN,
            format!("refusing to access sensitive path component `{segment}` in path `{rel}`"),
        ));
    }
    let parent_rel = parent_segments.join("/");
    let parent = if parent_rel.is_empty() {
        root.to_path_buf()
    } else {
        let candidate = join_rel_path(root, &parent_rel);
        let canonical = match std::fs::canonicalize(&candidate) {
            Ok(canonical) => canonical,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(json_error(
                    StatusCode::NOT_FOUND,
                    format!("path not found: {rel}"),
                ));
            }
            Err(err) => return Err(fs_error_for(rel, &err, "path not accessible")),
        };
        if !canonical.starts_with(root) {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("path escapes the project root: {rel}"),
            ));
        }
        let metadata = std::fs::metadata(&canonical)
            .map_err(|err| fs_error_for(rel, &err, "path not found"))?;
        if !metadata.is_dir() {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                format!("path is not a directory: {parent_rel}"),
            ));
        }
        canonical
    };
    let target = parent.join(name);
    let metadata = match std::fs::symlink_metadata(&target) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(json_error(
                StatusCode::NOT_FOUND,
                format!("path not found: {rel}"),
            ));
        }
        Err(err) => return Err(fs_error_for(rel, &err, "path not accessible")),
    };
    if metadata.file_type().is_symlink() {
        std::fs::remove_file(&target).map_err(|err| fs_error_for(rel, &err, "cannot delete"))?;
        return Ok("file");
    }
    let canonical_target = std::fs::canonicalize(&target)
        .map_err(|err| fs_error_for(rel, &err, "path not found"))?;
    if !canonical_target.starts_with(root) {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("path escapes the project root: {rel}"),
        ));
    }
    check_not_sensitive(root, &canonical_target, rel)?;
    if metadata.is_dir() {
        std::fs::remove_dir_all(&target)
            .map_err(|err| fs_error_for(rel, &err, "cannot delete directory"))?;
        Ok("dir")
    } else {
        std::fs::remove_file(&target).map_err(|err| fs_error_for(rel, &err, "cannot delete"))?;
        Ok("file")
    }
}

async fn delete_path(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let confirm_ok = query
        .get("confirm")
        .map(|value| value.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !confirm_ok {
        return json_error(
            StatusCode::BAD_REQUEST,
            "deletion is irreversible: pass confirm=true to delete a file or folder",
        );
    }
    let (root, project_id, project_name) = match resolve_file_root(&state, &query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let raw_path = query.get("path").map(String::as_str).unwrap_or("");
    if raw_path.trim().is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "path is required; the project root cannot be deleted",
        );
    }
    let rel = match normalize_rel_path(raw_path) {
        Ok(rel) => rel,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    if rel.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "cannot delete the project root");
    }
    let root_for_task = root.clone();
    let rel_for_task = rel.clone();
    let deleted =
        tokio::task::spawn_blocking(move || delete_target(&root_for_task, &rel_for_task)).await;
    let kind = match deleted {
        Ok(Ok(kind)) => kind,
        Ok(Err(response)) => return response,
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("filesystem task failed: {err}"),
            );
        }
    };
    notify_root_changed(&root);
    Json(json!({
        "ok": true,
        "project_id": project_id,
        "project_name": project_name,
        "root": root.to_string_lossy(),
        "path": rel,
        "kind": kind,
        "deleted": true,
    }))
    .into_response()
}

fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn modified_ns(metadata: &std::fs::Metadata) -> u128 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotEntry {
    /// 0 = file, 1 = directory, 2 = symlink (never followed).
    kind: u8,
    size: u64,
    modified_ns: u128,
}

type TreeSnapshot = HashMap<String, SnapshotEntry>;

fn scan_tree(root: &Path) -> Option<TreeSnapshot> {
    if !root.is_dir() {
        return None;
    }
    let mut out = TreeSnapshot::new();
    scan_dir(root, "", 0, &mut out)?;
    Some(out)
}

fn scan_dir(dir: &Path, rel_prefix: &str, depth: usize, out: &mut TreeSnapshot) -> Option<()> {
    if depth > 64 {
        return Some(());
    }
    let read_dir = match std::fs::read_dir(dir) {
        Ok(read_dir) => read_dir,
        Err(_) if depth == 0 => return None,
        Err(_) => return Some(()),
    };
    for item in read_dir.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        if name.starts_with(UPLOAD_TEMP_PREFIX) {
            continue;
        }
        let path = item.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let file_type = metadata.file_type();
        let sensitive = is_sensitive_component(&name);
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        if file_type.is_symlink() {
            out.insert(
                rel,
                SnapshotEntry {
                    kind: 2,
                    size: 0,
                    modified_ns: modified_ns(&metadata),
                },
            );
        } else if file_type.is_dir() {
            out.insert(
                rel.clone(),
                SnapshotEntry {
                    kind: 1,
                    size: 0,
                    modified_ns: 0,
                },
            );
            // Sensitive directories are reported by name but never descended into.
            if !sensitive {
                let _ = scan_dir(&path, &rel, depth + 1, out);
            }
        } else if file_type.is_file() {
            out.insert(
                rel,
                SnapshotEntry {
                    kind: 0,
                    size: metadata.len(),
                    modified_ns: modified_ns(&metadata),
                },
            );
        }
    }
    Some(())
}

fn diff_snapshots(old: &TreeSnapshot, new: &TreeSnapshot) -> Vec<(String, &'static str)> {
    let mut changes = Vec::new();
    for (path, entry) in new {
        match old.get(path) {
            None => changes.push((path.clone(), "create")),
            Some(previous) if previous != entry => changes.push((path.clone(), "modify")),
            _ => {}
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            changes.push((path.clone(), "delete"));
        }
    }
    changes
}

fn merge_pending(pending: &mut BTreeMap<String, &'static str>, path: String, change: &'static str) {
    match pending.get(&path).copied() {
        Some("create") if change == "modify" => {}
        _ => {
            pending.insert(path, change);
        }
    }
}

type ChangeListenerList = Vec<(u64, tokio::sync::mpsc::UnboundedSender<()>)>;

fn change_listeners() -> &'static Mutex<HashMap<String, ChangeListenerList>> {
    static LISTENERS: OnceLock<Mutex<HashMap<String, ChangeListenerList>>> = OnceLock::new();
    LISTENERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn root_key(root: &Path) -> String {
    root.to_string_lossy().into_owned()
}

fn register_change_listener(root: &Path) -> (u64, tokio::sync::mpsc::UnboundedReceiver<()>) {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut map = change_listeners()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    map.entry(root_key(root)).or_default().push((id, tx));
    (id, rx)
}

fn unregister_change_listener(root: &Path, id: u64) {
    let mut map = change_listeners()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let key = root_key(root);
    if let Some(list) = map.get_mut(&key) {
        list.retain(|(entry_id, _)| *entry_id != id);
        if list.is_empty() {
            map.remove(&key);
        }
    }
}

fn notify_root_changed(root: &Path) {
    let key = root_key(root);
    let mut map = change_listeners()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(list) = map.get_mut(&key) {
        list.retain(|(_, tx)| tx.send(()).is_ok());
        if list.is_empty() {
            map.remove(&key);
        }
    }
}

fn event_triggers_scan(value: &Value) -> bool {
    match value.get("type").and_then(Value::as_str) {
        Some("tool_result") => matches!(
            value.get("name").and_then(Value::as_str),
            Some("write" | "edit" | "bash")
        ),
        Some("subagent_event") => value.get("event").is_some_and(event_triggers_scan),
        _ => false,
    }
}

fn subscribe_new_sessions(
    state: &Arc<WebState>,
    project_id: &str,
    known: &mut std::collections::HashSet<String>,
    trigger_tx: &tokio::sync::mpsc::UnboundedSender<()>,
) {
    let slots: Vec<(String, Arc<super::SessionSlot>)> = {
        let sessions = state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions
            .iter()
            .map(|(session_id, slot)| (session_id.clone(), Arc::clone(slot)))
            .collect()
    };
    for (session_id, slot) in slots {
        if known.contains(&session_id) || slot.is_deleted() {
            continue;
        }
        let meta = crate::session_meta::load(&state.session_dir, &session_id);
        if state.session_project_id(meta.as_ref()).as_deref() != Some(project_id) {
            continue;
        }
        let mut rx = slot.events.subscribe();
        known.insert(session_id);
        let trigger_tx = trigger_tx.clone();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(value) => {
                        if event_triggers_scan(&value) && trigger_tx.send(()).is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if trigger_tx.send(()).is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}

async fn scan_and_enqueue(
    root: &Path,
    last_snapshot: &mut TreeSnapshot,
    pending: &mut BTreeMap<String, &'static str>,
    deadline: &mut Option<tokio::time::Instant>,
) {
    let root_for_scan = root.to_path_buf();
    let scanned = tokio::task::spawn_blocking(move || scan_tree(&root_for_scan)).await;
    let Ok(Some(snapshot)) = scanned else {
        return;
    };
    let changes = diff_snapshots(last_snapshot, &snapshot);
    *last_snapshot = snapshot;
    if changes.is_empty() {
        return;
    }
    let was_empty = pending.is_empty();
    for (path, change) in changes {
        merge_pending(pending, path, change);
    }
    if !pending.is_empty() && (was_empty || deadline.is_none()) {
        *deadline = Some(
            tokio::time::Instant::now() + Duration::from_millis(FILE_EVENTS_DEBOUNCE_MS),
        );
    }
}

fn build_files_changed_value(pending: &mut BTreeMap<String, &'static str>) -> Option<Value> {
    if pending.is_empty() {
        return None;
    }
    let total = pending.len();
    let changes: Vec<Value> = pending
        .iter()
        .take(FILE_EVENTS_MAX_PATHS)
        .map(|(path, change)| json!({ "path": path, "change": change }))
        .collect();
    let value = json!({
        "type": "files_changed",
        "changes": changes,
        "total": total,
        "truncated": total > FILE_EVENTS_MAX_PATHS,
        "at_ms": current_time_ms(),
    });
    pending.clear();
    Some(value)
}

fn flush_pending_frame(pending: &mut BTreeMap<String, &'static str>) -> Option<Event> {
    build_files_changed_value(pending)
        .and_then(|value| serde_json::to_string(&value).ok())
        .map(|text| Event::default().data(text))
}

async fn file_events_loop(
    state: Arc<WebState>,
    root: PathBuf,
    project_id: String,
    mut api_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    mut trigger_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    trigger_tx: tokio::sync::mpsc::UnboundedSender<()>,
    mut known_sessions: std::collections::HashSet<String>,
    listener_id: u64,
    mut last_snapshot: TreeSnapshot,
    out_tx: tokio::sync::mpsc::Sender<Result<Event, std::convert::Infallible>>,
) {
    let mut pending: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    let mut discovery = tokio::time::interval(Duration::from_millis(FILE_EVENTS_DISCOVERY_MS));
    discovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let deadline_future = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            _ = out_tx.closed() => break,
            maybe = api_rx.recv() => {
                match maybe {
                    Some(()) => {
                        while api_rx.try_recv().is_ok() {}
                        scan_and_enqueue(&root, &mut last_snapshot, &mut pending, &mut deadline).await;
                    }
                    None => break,
                }
            }
            Some(()) = trigger_rx.recv() => {
                while trigger_rx.try_recv().is_ok() {}
                scan_and_enqueue(&root, &mut last_snapshot, &mut pending, &mut deadline).await;
            }
            _ = deadline_future => {
                if let Some(frame) = flush_pending_frame(&mut pending) {
                    if out_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                deadline = if pending.is_empty() {
                    None
                } else {
                    Some(tokio::time::Instant::now() + Duration::from_millis(FILE_EVENTS_DEBOUNCE_MS))
                };
            }
            _ = discovery.tick() => {
                subscribe_new_sessions(&state, &project_id, &mut known_sessions, &trigger_tx);
                if out_tx.is_closed() {
                    break;
                }
            }
        }
    }
    unregister_change_listener(&root, listener_id);
}

async fn file_events(
    State(state): State<Arc<WebState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (root, project_id, project_name) = match resolve_file_root(&state, &query) {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let root_for_scan = root.clone();
    let initial = match tokio::task::spawn_blocking(move || scan_tree(&root_for_scan)).await {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "project root not found"),
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("filesystem task failed: {err}"),
            );
        }
    };
    let (listener_id, api_rx) = register_change_listener(&root);
    // Subscribe to matching session slots before returning the stream so tool completions
    // that happen immediately after the client connects are never missed.
    let (trigger_tx, trigger_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let mut known_sessions: std::collections::HashSet<String> = std::collections::HashSet::new();
    subscribe_new_sessions(&state, &project_id, &mut known_sessions, &trigger_tx);
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(64);
    let hello = json!({
        "type": "hello",
        "project_id": project_id.clone(),
        "project_name": project_name.clone(),
        "root": root.to_string_lossy(),
        "debounce_ms": FILE_EVENTS_DEBOUNCE_MS,
        "max_paths": FILE_EVENTS_MAX_PATHS,
    });
    if let Ok(text) = serde_json::to_string(&hello) {
        let _ = out_tx.try_send(Ok(Event::default().data(text)));
    }
    tokio::spawn(file_events_loop(
        Arc::clone(&state),
        root,
        project_id,
        api_rx,
        trigger_rx,
        trigger_tx,
        known_sessions,
        listener_id,
        initial,
        out_tx,
    ));
    Sse::new(ReceiverStream::new(out_rx))
        .keep_alive(KeepAlive::default())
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
            sitemap_persist: false,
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

    async fn send_request(
        app: &Router,
        request: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, headers, bytes)
    }

    async fn response_json(response: Response) -> (StatusCode, Value) {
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

    fn multipart_body(boundary: &str, parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (field, filename, data) in parts {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            match filename {
                Some(name) => out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{field}\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                    )
                    .as_bytes(),
                ),
                None => out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{field}\"\r\n\r\n").as_bytes(),
                ),
            }
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    fn upload_request(uri: &str, boundary: &str, body: Vec<u8>) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap()
    }

    async fn upload_raw(
        app: &Router,
        uri: &str,
        boundary: &str,
        parts: &[(&str, Option<&str>, &[u8])],
    ) -> (StatusCode, Value) {
        let request = upload_request(uri, boundary, multipart_body(boundary, parts));
        send(app, request).await
    }

    async fn mkdir_raw(app: &Router, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("POST")
            .uri("/api/files/mkdir")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        send(app, request).await
    }

    async fn rename_raw(app: &Router, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("POST")
            .uri("/api/files/rename")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        send(app, request).await
    }

    async fn delete_raw(app: &Router, query: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("DELETE")
            .uri(format!("/api/files?{query}"))
            .body(Body::empty())
            .unwrap();
        send(app, request).await
    }

    struct SseReader {
        stream: axum::body::BodyDataStream,
        buffer: String,
        frames: std::collections::VecDeque<Value>,
    }

    impl SseReader {
        fn new(response: Response) -> Self {
            Self {
                stream: response.into_body().into_data_stream(),
                buffer: String::new(),
                frames: std::collections::VecDeque::new(),
            }
        }

        fn parse_frames(&mut self) {
            while let Some(index) = self.buffer.find("\n\n") {
                let frame = self.buffer[..index].to_string();
                self.buffer.drain(..index + 2);
                for line in frame.split('\n') {
                    let line = line.trim_end_matches('\r');
                    if let Some(data) = line.strip_prefix("data:") {
                        let data = data.trim_start();
                        if let Ok(value) = serde_json::from_str::<Value>(data) {
                            self.frames.push_back(value);
                        }
                    }
                }
            }
        }

        async fn next_json(&mut self, timeout_ms: u64) -> Value {
            loop {
                self.parse_frames();
                if let Some(value) = self.frames.pop_front() {
                    return value;
                }
                let chunk = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    self.stream.next(),
                )
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out waiting for SSE frame; buffered: {:?}",
                        self.buffer
                    )
                });
                match chunk {
                    Some(Ok(bytes)) => {
                        self.buffer.push_str(&String::from_utf8_lossy(&bytes));
                    }
                    Some(Err(err)) => panic!("SSE stream error: {err}"),
                    None => panic!("SSE stream ended; buffered: {:?}", self.buffer),
                }
            }
        }
    }

    async fn open_file_events(app: &Router, uri: &str) -> SseReader {
        let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        assert!(
            content_type.starts_with("text/event-stream"),
            "unexpected content-type: {content_type}"
        );
        SseReader::new(response)
    }

    fn changed_paths(frame: &Value) -> Vec<String> {
        frame["changes"]
            .as_array()
            .unwrap_or_else(|| panic!("missing changes: {frame}"))
            .iter()
            .map(|item| item["path"].as_str().unwrap().to_string())
            .collect()
    }

    fn change_of<'a>(frame: &'a Value, path: &str) -> &'a str {
        frame["changes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == path)
            .unwrap_or_else(|| panic!("path {path} missing in frame: {frame}"))["change"]
            .as_str()
            .unwrap()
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

    #[tokio::test]
    async fn path_and_name_validation_rejects_windows_unsafe_segments() {
        let dir = TempDir::new("files-api-win-segments");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        for raw in ["foo ", "foo.", "CON", "dir/nul.txt"] {
            assert!(normalize_rel_path(raw).is_err(), "{raw:?} must be rejected");
        }
        assert!(normalize_rel_path(".. /evil").is_err());

        for (raw, needle) in [
            (".. /evil", "space"),
            ("foo ", "space"),
            ("foo.", "space"),
            ("CON", "reserved"),
            ("dir/COM1", "reserved"),
        ] {
            let (status, body) = mkdir_raw(
                &app,
                json!({"project_id": project_id, "path": raw}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{raw:?}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains(needle),
                "{raw:?}: {body}"
            );
        }
        assert!(!dir.path().join("evil").exists());
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            0,
            "rejected paths must not create any directory"
        );

        let uri = format!("/api/files/upload?project_id={project_id}");
        let (status, body) = upload_raw(
            &app,
            &uri,
            "XBOUND",
            &[
                ("file", Some("foo "), b"1".as_slice()),
                ("file", Some("foo."), b"2".as_slice()),
                ("file", Some("CON"), b"3".as_slice()),
                ("file", Some("ok.txt"), b"ok".as_slice()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["uploaded"], 1, "{body}");
        assert_eq!(body["failed"], 3, "{body}");
        for item in &body["files"].as_array().unwrap()[..3] {
            assert_eq!(item["ok"], false, "{item}");
            let err = item["error"].as_str().unwrap();
            assert!(
                err.contains("space") || err.contains("reserved Windows device name"),
                "{item}"
            );
        }
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        assert_eq!(std::fs::read(root.join("ok.txt")).unwrap(), b"ok");

        for bad in ["foo ", "foo.", "CON", "LPT1.txt"] {
            let (status, body) = rename_raw(
                &app,
                json!({"project_id": project_id, "path": "ok.txt", "new_name": bad}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {body}");
            assert!(root.join("ok.txt").exists());
        }
    }

    #[tokio::test]
    async fn upload_rejects_oversized_body_and_too_many_parts_and_rolls_back() {
        let dir = TempDir::new("files-api-upload-limits");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("docs/existing.txt"), "original").unwrap();
        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let uri = format!("/api/files/upload?project_id={project_id}&path=docs");

        // Content-Length pre-rejection (413) before consuming the body.
        let request = Request::builder()
            .method("POST")
            .uri(&uri)
            .header("content-type", "multipart/form-data; boundary=XBOUND")
            .header("content-length", "4096")
            .body(Body::from(multipart_body(
                "XBOUND",
                &[("file", Some("pre.txt"), b"x".as_slice())],
            )))
            .unwrap();
        let (status, body) = response_json(
            upload_files_with_limits(Arc::clone(&state), request, 1024, 100, 10).await,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert!(!root.join("docs/pre.txt").exists());

        // Streaming total limit triggers on the second chunk after earlier parts were
        // finalized: new files are removed and overwritten files restored.
        let full = multipart_body(
            "XBOUND",
            &[
                ("file", Some("existing.txt"), b"replacement".as_slice()),
                ("file", Some("first.txt"), b"first-content".as_slice()),
                ("file", Some("last.txt"), b"last-content".as_slice()),
            ],
        );
        let split = full.len() - 12; // keep the closing boundary in the second chunk
        let chunk1 = Bytes::from(full[..split].to_vec());
        let chunk2 = Bytes::from(full[split..].to_vec());
        let limit = split as u64 + 4;
        let stream = futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(chunk1),
            Ok(chunk2),
        ]);
        let request = Request::builder()
            .method("POST")
            .uri(&uri)
            .header("content-type", "multipart/form-data; boundary=XBOUND")
            .body(Body::from_stream(stream))
            .unwrap();
        let (status, body) = response_json(
            upload_files_with_limits(Arc::clone(&state), request, 1024, limit, 10).await,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert_eq!(
            std::fs::read(root.join("docs/existing.txt")).unwrap(),
            b"original",
            "overwritten file must be restored on rollback"
        );
        assert!(!root.join("docs/first.txt").exists(), "finalized new files removed");
        assert!(!root.join("docs/last.txt").exists());

        // Malformed body (missing closing boundary) also rolls back finalized parts.
        let mut truncated = multipart_body(
            "XBOUND",
            &[
                ("file", Some("existing.txt"), b"again".as_slice()),
                ("file", Some("new.txt"), b"new".as_slice()),
            ],
        );
        truncated.truncate(truncated.len() - 12);
        let request = upload_request(&uri, "XBOUND", truncated);
        let (status, body) = response_json(
            upload_files_with_limits(Arc::clone(&state), request, 1024, 1_000_000, 10).await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(std::fs::read(root.join("docs/existing.txt")).unwrap(), b"original");
        assert!(!root.join("docs/new.txt").exists());

        // Part-count limit aborts and rolls back earlier finalized files too.
        let request = upload_request(
            &uri,
            "XBOUND",
            multipart_body(
                "XBOUND",
                &[
                    ("file", Some("one.txt"), b"1".as_slice()),
                    ("file", Some("two.txt"), b"2".as_slice()),
                ],
            ),
        );
        let (status, body) = response_json(
            upload_files_with_limits(Arc::clone(&state), request, 4096, 1_000_000, 1).await,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert!(!root.join("docs/one.txt").exists());
        assert!(!root.join("docs/two.txt").exists());

        let mut names: Vec<String> = std::fs::read_dir(root.join("docs"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["existing.txt".to_string()]);
    }

    #[tokio::test]
    async fn upload_multiple_files_validates_names_overwrites_and_limits() {
        let dir = TempDir::new("files-api-upload");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let uri = &format!("/api/files/upload?project_id={project_id}&path=docs");

        let (status, body) = upload_raw(
            &app,
            uri,
            "XBOUND",
            &[
                ("note", None, b"ignored".as_slice()),
                ("file", Some("a.txt"), b"hello".as_slice()),
                ("files", Some("b.txt"), b"world".as_slice()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true, "{body}");
        assert_eq!(body["project_id"], project_id);
        assert_eq!(body["project_name"], "Work");
        assert_eq!(body["path"], "docs");
        assert_eq!(body["uploaded"], 2);
        assert_eq!(body["failed"], 0);
        let files = body["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["name"], "a.txt");
        assert_eq!(files[0]["ok"], true);
        assert_eq!(files[0]["size"], 5);
        assert_eq!(files[0]["path"], "docs/a.txt");
        assert_eq!(files[0]["overwritten"], false);
        assert!(files[0].get("error").is_none(), "{}", files[0]);
        assert_eq!(files[1]["name"], "b.txt");
        assert_eq!(files[1]["path"], "docs/b.txt");
        assert_eq!(files[1]["overwritten"], false);
        assert_eq!(std::fs::read(root.join("docs/a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(root.join("docs/b.txt")).unwrap(), b"world");
        assert!(!root.join("docs").join("note").exists());
        assert!(
            std::fs::read_dir(root.join("docs"))
                .unwrap()
                .all(|item| !item
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".oxsy-upload-"))
        );

        // Overwriting an existing regular file replaces its content atomically.
        let (status, body) = upload_raw(
            &app,
            uri,
            "XBOUND",
            &[("file", Some("a.txt"), b"replaced!".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["files"][0]["overwritten"], true);
        assert_eq!(body["files"][0]["size"], 9);
        assert_eq!(body["files"][0]["path"], "docs/a.txt");
        assert_eq!(std::fs::read(root.join("docs/a.txt")).unwrap(), b"replaced!");

        // Invalid filenames fail individually without blocking valid files in the same batch.
        let (status, body) = upload_raw(
            &app,
            uri,
            "XBOUND",
            &[
                ("file", Some("../evil.txt"), b"bad".as_slice()),
                ("file", Some("sub/x.txt"), b"bad".as_slice()),
                ("file", Some(".."), b"bad".as_slice()),
                ("file", Some("good.txt"), b"ok".as_slice()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["uploaded"], 1);
        assert_eq!(body["failed"], 3);
        let files = body["files"].as_array().unwrap();
        assert_eq!(files.len(), 4);
        assert_eq!(files[0]["name"], "../evil.txt");
        assert_eq!(files[0]["ok"], false);
        assert!(
            files[0]["error"].as_str().unwrap().contains("invalid filename"),
            "{}",
            files[0]
        );
        assert!(
            files[0]["error"].as_str().unwrap().contains("path separators"),
            "{}",
            files[0]
        );
        assert_eq!(files[1]["name"], "sub/x.txt");
        assert!(
            files[1]["error"].as_str().unwrap().contains("path separators"),
            "{}",
            files[1]
        );
        assert_eq!(files[2]["name"], "..");
        assert!(files[2]["error"].as_str().unwrap().contains("`..`"), "{}", files[2]);
        assert_eq!(files[3]["path"], "docs/good.txt");
        assert_eq!(std::fs::read(root.join("docs/good.txt")).unwrap(), b"ok");
        assert!(!dir.path().join("evil.txt").exists());
        assert!(!root.join("docs/sub").exists());

        // Sensitive names are rejected per file.
        let (status, body) = upload_raw(
            &app,
            uri,
            "XBOUND",
            &[("file", Some(".env"), b"X=1".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], false);
        assert!(
            body["files"][0]["error"].as_str().unwrap().contains("sensitive"),
            "{body}"
        );
        assert!(!root.join("docs/.env").exists());

        // Per-file limit (lowered for the test) rejects only the oversized file.
        let body_bytes = multipart_body(
            "XBOUND",
            &[
                ("file", Some("small.txt"), b"1234".as_slice()),
                ("file", Some("big.txt"), b"123456789".as_slice()),
            ],
        );
        let request = upload_request(uri, "XBOUND", body_bytes);
        let response = upload_files_with_limit(Arc::clone(&state), request, 8).await;
        let (status, body) = response_json(response).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["uploaded"], 1);
        assert_eq!(body["failed"], 1);
        assert_eq!(body["files"][0]["path"], "docs/small.txt");
        assert_eq!(body["files"][1]["name"], "big.txt");
        assert!(
            body["files"][1]["error"].as_str().unwrap().contains("8 byte limit"),
            "{body}"
        );
        assert_eq!(std::fs::read(root.join("docs/small.txt")).unwrap(), b"1234");
        assert!(!root.join("docs/big.txt").exists());
        assert!(
            std::fs::read_dir(root.join("docs"))
                .unwrap()
                .all(|item| !item
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".oxsy-upload-"))
        );

        // Request-level validation.
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (status, body) = send(&app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("multipart/form-data"),
            "{body}"
        );
        let (status, body) = upload_raw(
            &app,
            uri,
            "XBOUND",
            &[("note", None, b"just text".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("no file part"), "{body}");

        let missing_uri = format!("/api/files/upload?project_id={project_id}&path=missing");
        let (status, body) = upload_raw(
            &app,
            &missing_uri,
            "XBOUND",
            &[("file", Some("x.txt"), b"x".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("folder not found: missing"),
            "{body}"
        );
        let traversal_uri = format!("/api/files/upload?project_id={project_id}&path=../docs");
        let (status, body) = upload_raw(
            &app,
            &traversal_uri,
            "XBOUND",
            &[("file", Some("x.txt"), b"x".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("parent directory"),
            "{body}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn upload_rejects_symlink_targets_and_escaping_folders() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-upload-symlink");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("real.txt"), "real").unwrap();
        symlink(root.join("real.txt"), root.join("link.txt")).unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let uri = format!("/api/files/upload?project_id={project_id}");

        let (status, body) = upload_raw(
            &app,
            &uri,
            "XBOUND",
            &[
                ("file", Some("link.txt"), b"overwrite".as_slice()),
                ("file", Some("plain.txt"), b"plain".as_slice()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], false);
        assert_eq!(body["files"][0]["ok"], false);
        assert!(
            body["files"][0]["error"]
                .as_str()
                .unwrap()
                .contains("target is a symlink: link.txt"),
            "{body}"
        );
        assert_eq!(body["files"][1]["ok"], true);
        assert_eq!(std::fs::read(root.join("real.txt")).unwrap(), b"real");
        assert_eq!(std::fs::read(root.join("plain.txt")).unwrap(), b"plain");

        let escape_uri = format!("/api/files/upload?project_id={project_id}&path=escape-dir");
        let (status, body) = upload_raw(
            &app,
            &escape_uri,
            "XBOUND",
            &[("file", Some("owned.txt"), b"no".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path escapes the project root: escape-dir"),
            "{body}"
        );
        assert!(!outside.join("owned.txt").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_serves_files_and_rejects_traversal_symlinks_and_sensitive() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-download");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("hello.txt"), "hello download").unwrap();
        std::fs::write(root.join("sub/中文.txt"), "你好").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "TOP SECRET").unwrap();
        symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let dl_request = |path: &str| -> Request<Body> {
            Request::builder()
                .uri(format!(
                    "/api/files/download?project_id={project_id}&path={path}"
                ))
                .body(Body::empty())
                .unwrap()
        };

        let (status, headers, bytes) = send_request(&app, dl_request("hello.txt")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, b"hello download");
        assert_eq!(
            headers.get("content-type").unwrap(),
            "application/octet-stream"
        );
        let cd = headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cd.contains("attachment; filename=\"hello.txt\""), "{cd}");
        assert!(cd.contains("filename*=UTF-8''hello.txt"), "{cd}");
        assert_eq!(headers.get("content-length").unwrap(), "14");
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert!(
            headers
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("sandbox")
        );

        let (status, headers, bytes) =
            send_request(&app, dl_request("sub/%E4%B8%AD%E6%96%87.txt")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, "你好".as_bytes());
        let cd = headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cd.contains("attachment; filename=\"__.txt\""), "{cd}");
        assert!(cd.contains("filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"), "{cd}");

        let (status, body) = send(&app, dl_request("sub")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("directory"), "{body}");
        let (status, body) = send(&app, dl_request("missing.txt")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path not found: missing.txt"),
            "{body}"
        );
        let (status, body) = send(
            &app,
            Request::builder()
                .uri(format!("/api/files/download?project_id={project_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("path is required"),
            "{body}"
        );

        for (raw, needle) in [
            ("..%2Foutside%2Fsecret.txt", "parent directory"),
            ("%2E%2E%2Foutside%2Fsecret.txt", "parent directory"),
            ("%2Fetc%2Fpasswd", "absolute paths"),
            ("..%5Csecret.txt", "backslashes"),
            ("C:%5CWindows", "backslashes"),
            ("escape.txt", "path escapes the project root: escape.txt"),
            (
                "escape-dir%2Fsecret.txt",
                "path escapes the project root: escape-dir/secret.txt",
            ),
        ] {
            let (status, headers, bytes) = send_request(&app, dl_request(raw)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains(needle), "{raw}: {text}");
            assert!(!text.contains("TOP SECRET"), "{raw}: {text}");
            assert!(headers.get("content-disposition").is_none(), "{raw}");
        }

        let (status, body) = send(&app, dl_request(".env")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("sensitive"), "{body}");
        assert!(!body.to_string().contains("SECRET=1"), "{body}");

        // Cross-project: the other project's id serves its own file, project A cannot see it.
        let root_b = dir.path().join("work-b");
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::write(root_b.join("b.txt"), "b file").unwrap();
        let project_b = create_project(&app, "B", &root_b).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();
        let (status, body) = send(&app, dl_request("b.txt")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let request = Request::builder()
            .uri(format!(
                "/api/files/download?project_id={project_b_id}&path=b.txt"
            ))
            .body(Body::empty())
            .unwrap();
        let (status, _, bytes) = send_request(&app, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, b"b file");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mkdir_creates_nested_folders_and_rejects_existing_or_escaping_paths() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-mkdir");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("file.txt"), "x").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        let (status, body) =
            mkdir_raw(&app, json!({"project_id": project_id, "path": "a/b/c"})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["path"], "a/b/c");
        assert_eq!(body["name"], "c");
        assert_eq!(body["project_id"], project_id);
        assert!(root.join("a/b/c").is_dir());

        let (status, body) =
            mkdir_raw(&app, json!({"project_id": project_id, "path": "a/b/c"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path already exists: a/b/c"),
            "{body}"
        );
        let (status, body) =
            mkdir_raw(&app, json!({"project_id": project_id, "path": "file.txt"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) =
            mkdir_raw(&app, json!({"project_id": project_id, "path": "file.txt/sub"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path is not a directory: file.txt"),
            "{body}"
        );

        for (request, needle) in [
            (json!({"project_id": project_id}), "path is required"),
            (json!({"project_id": project_id, "path": "."}), "project root"),
            (json!({"project_id": project_id, "path": "../evil"}), "parent directory"),
            (json!({"project_id": project_id, "path": "/abs"}), "absolute paths"),
            (json!({"project_id": project_id, "path": "a\\b"}), "backslashes"),
        ] {
            let (status, body) = mkdir_raw(&app, request.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains(needle),
                "{request}: {body}"
            );
        }
        let (status, body) =
            mkdir_raw(&app, json!({"project_id": project_id, "path": ".ssh/new"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("sensitive"), "{body}");
        let (status, body) =
            mkdir_raw(&app, json!({"project_id": project_id, "path": "escape-dir/new"})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path escapes the project root: escape-dir/new"),
            "{body}"
        );
        assert!(!outside.join("new").exists());

        let request = Request::builder()
            .method("POST")
            .uri("/api/files/mkdir")
            .header("content-type", "application/json")
            .body(Body::from("{bad"))
            .unwrap();
        let (status, body) = send(&app, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("invalid JSON body"),
            "{body}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_requires_confirm_and_refuses_root_and_outside_paths() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-delete");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("tree/deep")).unwrap();
        std::fs::write(root.join("a.txt"), "a").unwrap();
        std::fs::write(root.join("tree/deep/f.txt"), "f").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "OUTSIDE").unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();
        symlink(outside.join("secret.txt"), root.join("escape-file.txt")).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let q = |extra: &str| format!("project_id={project_id}&{extra}");

        for extra in ["path=a.txt", "path=a.txt&confirm=false", "path=a.txt&confirm=yes"] {
            let (status, body) = delete_raw(&app, &q(extra)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{extra}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains("confirm=true"),
                "{extra}: {body}"
            );
            assert!(root.join("a.txt").exists());
        }
        let (status, body) = delete_raw(&app, &q("path=a.txt&confirm=true")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["deleted"], true);
        assert_eq!(body["kind"], "file");
        assert_eq!(body["path"], "a.txt");
        assert!(!root.join("a.txt").exists());

        let (status, body) = delete_raw(&app, &q("path=tree&confirm=true")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["kind"], "dir");
        assert!(!root.join("tree").exists());

        for extra in ["path=&confirm=true", "path=.&confirm=true", "path=./&confirm=true"] {
            let (status, body) = delete_raw(&app, &q(extra)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{extra}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains("root"),
                "{extra}: {body}"
            );
            assert!(root.is_dir());
        }
        for (extra, expected, needle) in [
            (
                "path=..%2Foutside%2Fsecret.txt&confirm=true",
                StatusCode::BAD_REQUEST,
                "parent directory",
            ),
            (
                "path=%2Fetc%2Fpasswd&confirm=true",
                StatusCode::BAD_REQUEST,
                "absolute paths",
            ),
            (
                "path=escape-dir%2Fsecret.txt&confirm=true",
                StatusCode::BAD_REQUEST,
                "path escapes the project root: escape-dir/secret.txt",
            ),
            (
                "path=nope.txt&confirm=true",
                StatusCode::NOT_FOUND,
                "path not found: nope.txt",
            ),
            (
                "path=.env&confirm=true",
                StatusCode::FORBIDDEN,
                "sensitive",
            ),
        ] {
            let (status, body) = delete_raw(&app, &q(extra)).await;
            assert_eq!(status, expected, "{extra}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains(needle),
                "{extra}: {body}"
            );
        }
        assert!(outside.join("secret.txt").exists());
        assert!(root.join(".env").exists());
        assert!(root.join("escape-dir").exists());

        // Removing a symlink removes only the link, never the outside target.
        let (status, body) = delete_raw(&app, &q("path=escape-file.txt&confirm=true")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!root.join("escape-file.txt").exists());
        assert!(outside.join("secret.txt").exists());
        let (status, body) = delete_raw(&app, &q("path=escape-dir&confirm=true")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!root.join("escape-dir").exists());
        assert!(outside.exists());
        assert!(outside.join("secret.txt").exists());
    }

    #[tokio::test]
    async fn new_file_apis_enforce_project_isolation_and_session_conflicts() {
        let dir = TempDir::new("files-api-isolation");
        let root_a = dir.path().join("work-a");
        let root_b = dir.path().join("work-b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::write(root_b.join("b.txt"), "b").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project_a = create_project(&app, "A", &root_a).await;
        let project_a_id = project_a["id"].as_str().unwrap().to_string();
        let project_b = create_project(&app, "B", &root_b).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();
        let session_id = "files-isolation-session";
        let meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "t",
            root_a.to_string_lossy(),
        )
        .in_project(&project_a_id);
        crate::session_meta::save(&state.session_dir, &meta).unwrap();

        // A session belonging to project A conflicts with project B on every new endpoint.
        let conflict_upload =
            format!("/api/files/upload?session_id={session_id}&project_id={project_b_id}");
        let (status, body) = upload_raw(
            &app,
            &conflict_upload,
            "XBOUND",
            &[("file", Some("x.txt"), b"x".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("conflict"), "{body}");
        assert!(!root_b.join("x.txt").exists());
        let (status, body) = mkdir_raw(
            &app,
            json!({"session_id": session_id, "project_id": project_b_id, "path": "new"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("conflict"), "{body}");
        assert!(!root_b.join("new").exists());
        let conflict_delete = format!(
            "session_id={session_id}&project_id={project_b_id}&path=b.txt&confirm=true"
        );
        let (status, body) = delete_raw(&app, &conflict_delete).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("conflict"), "{body}");
        assert!(root_b.join("b.txt").exists());
        let (status, body) = get_json(
            &app,
            &format!(
                "/api/files/download?session_id={session_id}&project_id={project_b_id}&path=b.txt"
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("conflict"), "{body}");
        let (status, body) = get_json(
            &app,
            &format!("/api/files/events?session_id={session_id}&project_id={project_b_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("conflict"), "{body}");

        // Unknown / invalid project ids are rejected.
        for path in [
            "/api/files/events?project_id=missing-project",
            "/api/files/download?project_id=missing-project&path=x",
        ] {
            let (status, body) = get_json(&app, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains("project not found"),
                "{path}: {body}"
            );
        }
        let (status, body) = upload_raw(
            &app,
            "/api/files/upload?project_id=missing-project",
            "XBOUND",
            &[("file", Some("x.txt"), b"x".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, body) =
            mkdir_raw(&app, json!({"project_id": "bad id", "path": "x"})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"].as_str().unwrap().contains("invalid project id"),
            "{body}"
        );
        let (status, body) =
            delete_raw(&app, "project_id=missing-project&path=x&confirm=true").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

        // A session's effective cwd resolves to its own directory, leaving the project root alone.
        let session_root = dir.path().join("session-root");
        std::fs::create_dir_all(&session_root).unwrap();
        let sid = "files-isolation-session-cwd";
        let cwd_meta = crate::session_meta::SessionMeta::fresh(
            sid,
            "t",
            session_root.to_string_lossy(),
        )
        .in_project(&project_a_id);
        crate::session_meta::save(&state.session_dir, &cwd_meta).unwrap();
        let uri = format!("/api/files/upload?session_id={sid}&project_id={project_a_id}");
        let (status, body) = upload_raw(
            &app,
            &uri,
            "XBOUND",
            &[("file", Some("s.txt"), b"s".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["path"], "");
        assert_eq!(body["files"][0]["path"], "s.txt");
        assert!(session_root.join("s.txt").is_file());
        assert!(!root_a.join("s.txt").exists());
        let (status, _, bytes) = send_request(
            &app,
            Request::builder()
                .uri(format!("/api/files/download?session_id={sid}&path=s.txt"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, b"s");

        // Project A cannot reach project B through traversal paths.
        let escape = format!("/api/files/upload?project_id={project_a_id}&path=..%2Fwork-b");
        let (status, body) = upload_raw(
            &app,
            &escape,
            "XBOUND",
            &[("file", Some("x.txt"), b"x".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(!root_b.join("x.txt").exists());
    }

    #[tokio::test]
    async fn file_events_stream_hello_merges_changes_and_delete() {
        let dir = TempDir::new("files-api-events");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("existing.txt"), "one").unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let mut reader =
            open_file_events(&app, &format!("/api/files/events?project_id={project_id}")).await;
        let hello = reader.next_json(2000).await;
        assert_eq!(hello["type"], "hello", "{hello}");
        assert_eq!(hello["project_id"], project_id);
        assert_eq!(hello["project_name"], "Work");
        assert_eq!(hello["debounce_ms"], 500);
        assert_eq!(hello["max_paths"], 100);
        assert_eq!(
            hello["root"],
            std::fs::canonicalize(&root).unwrap().display().to_string()
        );

        // One multipart upload with several files produces one merged change frame.
        let upload_uri = format!("/api/files/upload?project_id={project_id}");
        let (status, body) = upload_raw(
            &app,
            &upload_uri,
            "XBOUND",
            &[
                ("file", Some("a.txt"), b"a".as_slice()),
                ("file", Some("b.txt"), b"b".as_slice()),
                ("file", Some("c.txt"), b"c".as_slice()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let frame = reader.next_json(3000).await;
        assert_eq!(frame["type"], "files_changed", "{frame}");
        assert_eq!(frame["total"], 3, "{frame}");
        assert_eq!(frame["truncated"], false, "{frame}");
        let mut paths = changed_paths(&frame);
        paths.sort();
        assert_eq!(paths, vec!["a.txt", "b.txt", "c.txt"], "{frame}");
        assert_eq!(change_of(&frame, "a.txt"), "create");
        assert!(frame.get("content").is_none(), "{frame}");

        // Two rapid mkdir calls within the 500 ms window merge into one message.
        let (r1, r2) = tokio::join!(
            mkdir_raw(&app, json!({"project_id": project_id, "path": "dir-one"})),
            mkdir_raw(&app, json!({"project_id": project_id, "path": "dir-two"})),
        );
        assert_eq!(r1.0, StatusCode::OK, "{}", r1.1);
        assert_eq!(r2.0, StatusCode::OK, "{}", r2.1);
        let frame = reader.next_json(3000).await;
        assert_eq!(frame["type"], "files_changed", "{frame}");
        let mut paths = changed_paths(&frame);
        paths.sort();
        assert_eq!(paths, vec!["dir-one", "dir-two"], "{frame}");
        assert_eq!(frame["total"], 2, "{frame}");
        assert_eq!(change_of(&frame, "dir-one"), "create");
        assert_eq!(change_of(&frame, "dir-two"), "create");

        // Delete API change.
        let (status, body) = delete_raw(
            &app,
            &format!("project_id={project_id}&path=b.txt&confirm=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let frame = reader.next_json(3000).await;
        assert_eq!(frame["type"], "files_changed", "{frame}");
        assert_eq!(changed_paths(&frame), vec!["b.txt"], "{frame}");
        assert_eq!(change_of(&frame, "b.txt"), "delete");

        // Rename emits delete(old) + create(new) in the change stream.
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "a.txt", "new_name": "renamed.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let frame = reader.next_json(3000).await;
        assert_eq!(frame["type"], "files_changed", "{frame}");
        let mut paths = changed_paths(&frame);
        paths.sort();
        assert_eq!(paths, vec!["a.txt", "renamed.txt"], "{frame}");
        assert_eq!(change_of(&frame, "a.txt"), "delete");
        assert_eq!(change_of(&frame, "renamed.txt"), "create");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rename_files_folders_validates_names_conflicts_root_and_escapes() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("files-api-rename");
        let root = dir.path().join("work");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::create_dir_all(root.join("folder/sub")).unwrap();
        std::fs::write(root.join("docs/a.txt"), "alpha").unwrap();
        std::fs::write(root.join("docs/taken.txt"), "taken").unwrap();
        std::fs::write(root.join("folder/sub/inner.txt"), "inner").unwrap();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "OUTSIDE").unwrap();
        symlink(outside.join("secret.txt"), root.join("escape-file.txt")).unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();

        // Rename a file within its folder.
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "docs/a.txt", "new_name": "b.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["project_id"], project_id);
        assert_eq!(body["project_name"], "Work");
        assert_eq!(body["path"], "docs/b.txt");
        assert_eq!(body["name"], "b.txt");
        assert_eq!(
            body["root"],
            std::fs::canonicalize(&root).unwrap().display().to_string()
        );
        assert!(!root.join("docs/a.txt").exists());
        assert_eq!(std::fs::read(root.join("docs/b.txt")).unwrap(), b"alpha");

        // Rename a folder (contents move with it).
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "folder", "new_name": "renamed-folder"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["path"], "renamed-folder");
        assert_eq!(body["name"], "renamed-folder");
        assert!(!root.join("folder").exists());
        assert_eq!(
            std::fs::read(root.join("renamed-folder/sub/inner.txt")).unwrap(),
            b"inner"
        );

        // Invalid names return 400 and leave the source untouched.
        for (new_name, needle) in [
            ("", "new_name is required"),
            (".", "must not be `.` or `..`"),
            ("..", "must not be `.` or `..`"),
            ("sub/x.txt", "path separators"),
            ("sub\\x.txt", "path separators"),
            ("bad\nname", "control characters"),
            ("a:b", "must not contain `:`"),
        ] {
            let (status, body) = rename_raw(
                &app,
                json!({"project_id": project_id, "path": "docs/b.txt", "new_name": new_name}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{new_name:?}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains(needle),
                "{new_name:?}: {body}"
            );
            assert!(root.join("docs/b.txt").exists());
        }
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "docs/b.txt", "new_name": ".env"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("sensitive"), "{body}");
        assert!(root.join("docs/b.txt").exists());

        // Existing destinations return 409 naming the existing path.
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "docs/b.txt", "new_name": "taken.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path already exists: docs/taken.txt"),
            "{body}"
        );
        assert_eq!(std::fs::read(root.join("docs/b.txt")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(root.join("docs/taken.txt")).unwrap(), b"taken");
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "docs/b.txt", "new_name": "b.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path already exists: docs/b.txt"),
            "{body}"
        );

        // The project root itself cannot be renamed.
        for path in [Value::Null, json!(""), json!("."), json!("./")] {
            let mut request = json!({"project_id": project_id, "new_name": "renamed-root"});
            if !path.is_null() {
                request["path"] = path.clone();
            }
            let (status, body) = rename_raw(&app, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains("root"),
                "{path}: {body}"
            );
            assert!(root.is_dir());
            assert!(!dir.path().join("renamed-root").exists());
        }

        // Missing source, traversal and escaping paths are rejected.
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": "docs/nope.txt", "new_name": "x.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("path not found: docs/nope.txt"),
            "{body}"
        );
        for (path, needle) in [
            ("../outside/secret.txt", "parent directory"),
            ("/etc/passwd", "absolute paths"),
            ("docs\\b.txt", "backslashes"),
            (
                "escape-file.txt",
                "path escapes the project root: escape-file.txt",
            ),
            (
                "escape-dir/secret.txt",
                "path escapes the project root: escape-dir/secret.txt",
            ),
        ] {
            let (status, body) = rename_raw(
                &app,
                json!({"project_id": project_id, "path": path, "new_name": "moved.txt"}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            assert!(
                body["error"].as_str().unwrap().contains(needle),
                "{path}: {body}"
            );
        }
        assert!(outside.join("secret.txt").exists());
        assert!(root.join("escape-file.txt").exists());
        assert!(!root.join("moved.txt").exists());
        assert!(!root.join("docs/moved.txt").exists());
        assert!(!outside.join("moved.txt").exists());

        // Sensitive source paths are refused.
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_id, "path": ".env", "new_name": "env.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body["error"].as_str().unwrap().contains("sensitive"), "{body}");
        assert!(root.join(".env").exists());

        // Cross-project isolation: another project's id cannot rename this project's files.
        let root_b = dir.path().join("work-b");
        std::fs::create_dir_all(&root_b).unwrap();
        std::fs::write(root_b.join("b.txt"), "b").unwrap();
        let project_b = create_project(&app, "B", &root_b).await;
        let project_b_id = project_b["id"].as_str().unwrap().to_string();
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": project_b_id, "path": "docs/b.txt", "new_name": "x.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(root.join("docs/b.txt").exists());
        assert!(!root_b.join("docs").exists());
        let session_id = "files-rename-session";
        let meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "t",
            root.to_string_lossy(),
        )
        .in_project(&project_id);
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
        let (status, body) = rename_raw(
            &app,
            json!({
                "session_id": session_id,
                "project_id": project_b_id,
                "path": "b.txt",
                "new_name": "c.txt"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("conflict"), "{body}");
        assert!(root_b.join("b.txt").exists());
        let (status, body) = rename_raw(
            &app,
            json!({"project_id": "missing-project", "path": "b.txt", "new_name": "c.txt"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn file_events_are_triggered_by_agent_write_edit_bash_tools() {
        let dir = TempDir::new("files-api-events-tools");
        let root = dir.path().join("work");
        std::fs::create_dir_all(&root).unwrap();

        let state = test_state(&dir, None);
        let app = crate::web::router(Arc::clone(&state));
        let project = create_project(&app, "Work", &root).await;
        let project_id = project["id"].as_str().unwrap().to_string();
        let session_id = "files-events-session";
        let meta = crate::session_meta::SessionMeta::fresh(
            session_id,
            "t",
            root.to_string_lossy(),
        )
        .in_project(&project_id);
        crate::session_meta::save(&state.session_dir, &meta).unwrap();
        let slot = state.slot(session_id);
        let mut reader =
            open_file_events(&app, &format!("/api/files/events?project_id={project_id}")).await;
        let hello = reader.next_json(2000).await;
        assert_eq!(hello["type"], "hello", "{hello}");

        // `write` tool creates a file.
        std::fs::write(root.join("agent.txt"), "from write").unwrap();
        slot.events.publish(json!({
            "type": "tool_result",
            "name": "write",
            "is_error": false,
            "content": "ok"
        }));
        let frame = reader.next_json(3000).await;
        assert_eq!(changed_paths(&frame), vec!["agent.txt"], "{frame}");
        assert_eq!(change_of(&frame, "agent.txt"), "create");

        // A nested subagent `edit` tool modifies it.
        std::fs::write(root.join("agent.txt"), "modified by edit tool, longer").unwrap();
        slot.events.publish(json!({
            "type": "subagent_event",
            "event": {
                "type": "tool_result",
                "name": "edit",
                "is_error": false
            }
        }));
        let frame = reader.next_json(3000).await;
        assert_eq!(changed_paths(&frame), vec!["agent.txt"], "{frame}");
        assert_eq!(change_of(&frame, "agent.txt"), "modify");

        // `bash` completion picks up created and deleted files (even when the command failed).
        std::fs::write(root.join("bash-one.txt"), "1").unwrap();
        std::fs::write(root.join("bash-two.txt"), "2").unwrap();
        std::fs::remove_file(root.join("agent.txt")).unwrap();
        slot.events.publish(json!({
            "type": "tool_result",
            "name": "bash",
            "is_error": true,
            "content": "exit 1"
        }));
        let frame = reader.next_json(3000).await;
        let mut paths = changed_paths(&frame);
        paths.sort();
        assert_eq!(
            paths,
            vec!["agent.txt", "bash-one.txt", "bash-two.txt"],
            "{frame}"
        );
        assert_eq!(change_of(&frame, "agent.txt"), "delete");
        assert_eq!(change_of(&frame, "bash-one.txt"), "create");
        assert_eq!(change_of(&frame, "bash-two.txt"), "create");

        // Events from another project's session never leak into this project's stream.
        let other_root = dir.path().join("other");
        std::fs::create_dir_all(&other_root).unwrap();
        let other_project = create_project(&app, "Other", &other_root).await;
        let other_project_id = other_project["id"].as_str().unwrap().to_string();
        let other_sid = "files-events-other-session";
        let other_meta = crate::session_meta::SessionMeta::fresh(
            other_sid,
            "t",
            other_root.to_string_lossy(),
        )
        .in_project(&other_project_id);
        crate::session_meta::save(&state.session_dir, &other_meta).unwrap();
        let other_slot = state.slot(other_sid);
        tokio::time::sleep(Duration::from_millis(700)).await;
        std::fs::write(other_root.join("other.txt"), "other").unwrap();
        other_slot.events.publish(json!({
            "type": "tool_result",
            "name": "bash",
            "is_error": false,
            "content": "ok"
        }));
        let upload_uri = format!("/api/files/upload?project_id={project_id}");
        let (status, body) = upload_raw(
            &app,
            &upload_uri,
            "XBOUND",
            &[("file", Some("mine.txt"), b"m".as_slice())],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let frame = reader.next_json(3000).await;
        assert_eq!(changed_paths(&frame), vec!["mine.txt"], "{frame}");
    }

    #[test]
    fn file_event_helpers_cap_paths_and_filter_tool_names() {
        let mut pending: BTreeMap<String, &'static str> = BTreeMap::new();
        for index in 0..105 {
            pending.insert(format!("f{index:03}.txt"), "create");
        }
        let value = build_files_changed_value(&mut pending).expect("files_changed value");
        assert_eq!(value["type"], "files_changed");
        assert_eq!(value["total"], 105);
        assert_eq!(value["truncated"], true);
        assert_eq!(value["changes"].as_array().unwrap().len(), 100);
        assert!(pending.is_empty());
        assert!(build_files_changed_value(&mut pending).is_none());

        assert!(event_triggers_scan(
            &json!({"type": "tool_result", "name": "write"})
        ));
        assert!(event_triggers_scan(
            &json!({"type": "tool_result", "name": "edit"})
        ));
        assert!(event_triggers_scan(
            &json!({"type": "tool_result", "name": "bash"})
        ));
        assert!(!event_triggers_scan(
            &json!({"type": "tool_result", "name": "read"})
        ));
        assert!(event_triggers_scan(&json!({
            "type": "subagent_event",
            "event": {"type": "tool_result", "name": "bash"}
        })));
        assert!(!event_triggers_scan(
            &json!({"type": "text_delta", "text": "bash"})
        ));

        // Merge rule: create+modify keeps create, create+delete becomes delete.
        let mut merged: BTreeMap<String, &'static str> = BTreeMap::new();
        merge_pending(&mut merged, "a".to_string(), "create");
        merge_pending(&mut merged, "a".to_string(), "modify");
        assert_eq!(merged.get("a"), Some(&"create"));
        merge_pending(&mut merged, "b".to_string(), "create");
        merge_pending(&mut merged, "b".to_string(), "delete");
        assert_eq!(merged.get("b"), Some(&"delete"));
        merge_pending(&mut merged, "b".to_string(), "create");
        assert_eq!(merged.get("b"), Some(&"create"));
    }
}
