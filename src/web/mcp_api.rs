//! MCP server management HTTP API (design doc §14.5).
//!
//! * `GET /api/mcp/servers` → `200 {"servers": [<ServerJson>...]}` — cached runtime status
//!   (returns immediately without connecting to servers; triggers non-blocking
//!   `tools/list_changed` checks in the background).
//! * `POST /api/mcp/servers` with JSON body `{"name": "...", ...McpServerConfig fields}` →
//!   `200 {"ok": true, "server": <ServerJson>}` — persists into `mcp_servers.<name>` in
//!   `settings.json` and connects immediately (unless `disabled: true`). `409` on duplicate name.
//! * `GET /api/mcp/servers/{name}` → `200 {"ok": true, "name": ..., "scope": ..., "config": {...}, "server": <ServerJson>}`
//!   — stored config for edit-form prefill (`config` may include `headers` / `env` values and is
//!   never logged; callers must not echo secrets into error strings).
//! * `PATCH /api/mcp/servers/{name}` with partial JSON fields (`command` / `args` / `env` / `url` /
//!   `transport` / `headers` / `disabled`) → `200 {"ok": true, "server": <ServerJson>}`.
//!   Only supplied fields are modified; `null` (or `""` for string fields) clears a field.
//! * `DELETE /api/mcp/servers/{name}` → `200 {"ok": true, "name": ...}` — removes from settings
//!   (user and project layers that define it) and closes/unregisters the runtime server.
//! * `POST /api/mcp/servers/{name}/reconnect` → `200 {"ok": true, "server": <ServerJson>}`
//!   (`404 {"error": "..."}` for an unknown server name).
//! * `POST /api/mcp/servers/{name}/toggle` with JSON body `{"enabled": bool}` →
//!   `200 {"ok": true, "server": <ServerJson>}`; missing/non-boolean `enabled` → `400`,
//!   unknown server name → `404`.
//!
//! `<ServerJson>` always contains every field (`name`, `transport`, `target`, `enabled`,
//! `status`, `error`, `latency_ms`, `tools_count`, `tools` (`mcp__<server>__<tool>` full names),
//! `prompts_count`, `prompts`, `has_resources`). `target` is redacted (HTTP query values → `***`,
//! secret command args → `***`); configured headers (e.g. Authorization tokens) are never
//! serialized into `<ServerJson>` or error strings.

use super::WebState;
use crate::mcp::manager::McpServerStatusInfo;
use crate::mcp::McpServerConfig;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use serde_json::{Map, Value, json};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

/// Serializes MCP create/update/delete mutations (settings read-modify-write + runtime swap).
static MCP_ADMIN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `<ServerJson>` is `McpServerStatusInfo` (field names and nullability match spec directly).
pub type ServerJson = McpServerStatusInfo;

/// Routes for `/api/mcp/*` (state attached by [`super::router`]).
pub fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/mcp/servers", get(list_servers).post(create_server))
        .route(
            "/api/mcp/servers/{name}",
            get(get_server_config).patch(update_server).delete(delete_server),
        )
        .route("/api/mcp/servers/{name}/reconnect", post(reconnect_server))
        .route("/api/mcp/servers/{name}/toggle", post(toggle_server))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn is_unknown_server_error(err: &str) -> bool {
    err.starts_with("unknown MCP server") || err.starts_with("unknown mcp server")
}

async fn list_servers(State(state): State<Arc<WebState>>) -> Response {
    state.mcp.attach_tool_registry(&state.tools);
    let servers: Vec<ServerJson> = state.mcp.server_statuses().await;
    (StatusCode::OK, Json(json!({ "servers": servers }))).into_response()
}

async fn reconnect_server(State(state): State<Arc<WebState>>, Path(name): Path<String>) -> Response {
    if !state.mcp.has_server(&name) {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }
    state.mcp.attach_tool_registry(&state.tools);
    match state.mcp.reconnect_server(&name, Some(state.tools.as_ref())).await {
        Ok(server) => (StatusCode::OK, Json(json!({ "ok": true, "server": server }))).into_response(),
        Err(err) if is_unknown_server_error(&err) => {
            json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err),
    }
}

async fn toggle_server(
    State(state): State<Arc<WebState>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    // Validate `{"enabled": bool}` explicitly so malformed bodies return 400 (not 422).
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(value) if value.is_object() => value,
        _ => return json_error(StatusCode::BAD_REQUEST, "request body must be JSON like {\"enabled\": true}"),
    };
    let enabled = match parsed.get("enabled").and_then(Value::as_bool) {
        Some(enabled) => enabled,
        None => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "missing or invalid `enabled` field (expected boolean true/false)",
            );
        }
    };

    if !state.mcp.has_server(&name) {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }

    state.mcp.attach_tool_registry(&state.tools);
    match state.mcp.set_server_enabled(&name, enabled, state.tools.as_ref()).await {
        Ok(server) => (StatusCode::OK, Json(json!({ "ok": true, "server": server }))).into_response(),
        Err(err) if is_unknown_server_error(&err) => {
            json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err),
    }
}

// ---------------------------------------------------------------------------
// Create / read-config / update / delete (`mcp_servers` in settings.json + runtime)
// ---------------------------------------------------------------------------

const CONFIG_PATCH_FIELDS: [&str; 7] = [
    "command", "args", "env", "url", "transport", "headers", "disabled",
];

fn validate_server_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("`name` must not be empty".to_string());
    }
    if name.chars().count() > 64 {
        return Err("`name` must be at most 64 characters".to_string());
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err("`name` may only contain ASCII letters, digits, `_` or `-`".to_string());
    }
    // `mcp__<name>__` is the tool-ownership prefix: a `__` inside `<name>` would let server `foo`
    // claim server `foo__bar`'s tools via prefix matching.
    if name.contains("__") {
        return Err("`name` must not contain consecutive `__` (MCP tool prefix separator)".to_string());
    }
    Ok(())
}

fn validate_server_config(cfg: &McpServerConfig) -> Result<(), String> {
    let kind = cfg.transport_kind()?;
    if kind.is_http() {
        let raw = cfg.url.as_deref().map(str::trim).unwrap_or("");
        let parsed = url::Url::parse(raw).map_err(|err| format!("invalid MCP `url`: {err}"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err("MCP `url` must use http:// or https://".to_string());
        }
        if parsed.host_str().is_none() {
            return Err("MCP `url` must include a host".to_string());
        }
    }
    Ok(())
}

fn settings_paths(cwd: &FsPath) -> (PathBuf, PathBuf) {
    let project = cwd.join(".0xsy").join("settings.json");
    let user = crate::config::oxsy_home_dir()
        .map(|home| home.join("settings.json"))
        .unwrap_or_else(|| project.clone());
    (project, user)
}

fn read_settings_root(path: &FsPath) -> Result<Map<String, Value>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Ok(Map::new());
            }
            let value: Value = serde_json::from_str(&text)
                .map_err(|err| format!("cannot parse {}: {err}", path.display()))?;
            value
                .as_object()
                .cloned()
                .ok_or_else(|| format!("{} is not a JSON object", path.display()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

fn mcp_servers_map(root: &Map<String, Value>) -> Result<Option<&Map<String, Value>>, String> {
    match root.get("mcp_servers") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err("`mcp_servers` in settings.json is not an object".to_string()),
    }
}

fn read_entry_from(path: &FsPath, name: &str) -> Result<Option<Value>, String> {
    let root = read_settings_root(path)?;
    match mcp_servers_map(&root)?.and_then(|map| map.get(name)) {
        None | Some(Value::Null) => Ok(None),
        Some(value) if value.is_object() => Ok(Some(value.clone())),
        Some(_) => Err(format!("`mcp_servers.{name}` in {} is not an object", path.display())),
    }
}

fn write_mcp_entry_to(path: &FsPath, name: &str, entry: Option<Value>) -> Result<(), String> {
    let mut root = read_settings_root(path)?;
    let mcp_value = root.entry("mcp_servers".to_string()).or_insert_with(|| json!({}));
    if mcp_value.is_null() {
        *mcp_value = json!({});
    }
    let map = mcp_value
        .as_object_mut()
        .ok_or_else(|| format!("`mcp_servers` in {} is not an object", path.display()))?;
    match entry {
        Some(value) => {
            map.insert(name.to_string(), value);
        }
        None => {
            map.remove(name);
        }
    }

    let mut bytes = serde_json::to_vec_pretty(&Value::Object(root))
        .map_err(|err| format!("serialize settings failed: {err}"))?;
    bytes.push(b'\n');
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
        }
    }
    let tmp = path.with_extension(format!("json.oxsy-mcp-{}.tmp", std::process::id()));
    std::fs::write(&tmp, &bytes).map_err(|err| format!("cannot write {}: {err}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {err}", path.display()));
    }
    Ok(())
}

/// Locate the settings layer that defines `name` (project overrides user, matching `Config`).
/// Returns `(target_path, scope_label, existing_raw_entry)`.
fn resolve_entry_layer(
    project_path: &FsPath,
    user_path: &FsPath,
    name: &str,
) -> Result<(PathBuf, &'static str, Option<Value>), String> {
    if let Some(entry) = read_entry_from(project_path, name)? {
        if project_path != user_path {
            return Ok((project_path.to_path_buf(), "project", Some(entry)));
        }
        return Ok((user_path.to_path_buf(), "user", Some(entry)));
    }
    if let Some(entry) = read_entry_from(user_path, name)? {
        return Ok((user_path.to_path_buf(), "user", Some(entry)));
    }
    Ok((user_path.to_path_buf(), "user", None))
}

fn parse_json_object(body: &Bytes, what: &str) -> Result<Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(json_error(
            StatusCode::BAD_REQUEST,
            format!("request body must be a JSON object for {what}"),
        )),
    }
}

/// Apply patch fields onto a raw entry object. `null` removes a field; empty `command` / `url` /
/// `transport` strings also remove them so switching stdio ↔ HTTP in a form cleanly drops the other.
fn apply_config_fields(target: &mut Map<String, Value>, patch: &Map<String, Value>) -> Result<(), String> {
    for key in CONFIG_PATCH_FIELDS {
        let Some(value) = patch.get(key) else { continue };
        match key {
            "command" | "url" | "transport" => {
                let clear = value.is_null()
                    || value.as_str().is_some_and(|s| s.trim().is_empty());
                if clear {
                    target.remove(key);
                } else {
                    target.insert(key.to_string(), value.clone());
                }
            }
            "args" | "env" | "headers" | "disabled" => {
                if value.is_null() {
                    target.remove(key);
                } else {
                    target.insert(key.to_string(), value.clone());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn config_from_entry(name: &str, entry: &Map<String, Value>) -> Result<McpServerConfig, String> {
    let mut with_name = entry.clone();
    with_name.insert("name".to_string(), json!(name));
    let mut cfg: McpServerConfig = serde_json::from_value(Value::Object(with_name))
        .map_err(|err| format!("invalid MCP server config: {err}"))?;
    cfg.name = name.to_string();
    validate_server_config(&cfg)?;
    Ok(cfg)
}

/// Canonical JSON persisted in `settings.json` for a new server (`name` lives on the map key).
fn new_entry_storage_json(cfg: &McpServerConfig) -> Value {
    let mut obj = Map::new();
    if let Some(command) = cfg.command.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("command".to_string(), json!(command));
    }
    if !cfg.args.is_empty() {
        obj.insert("args".to_string(), json!(cfg.args));
    }
    if !cfg.env.is_empty() {
        obj.insert("env".to_string(), json!(cfg.env));
    }
    if let Some(url) = cfg.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("url".to_string(), json!(url));
    }
    if let Some(transport) = cfg.transport.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("transport".to_string(), json!(transport));
    }
    if !cfg.headers.is_empty() {
        obj.insert("headers".to_string(), json!(cfg.headers));
    }
    if cfg.disabled {
        obj.insert("disabled".to_string(), json!(true));
    }
    Value::Object(obj)
}

/// JSON view of a stored config for the edit form (includes `name`; never expanded env values).
fn config_response_json(cfg: &McpServerConfig) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(cfg.name));
    obj.insert("transport".to_string(), json!(cfg.transport_label()));
    obj.insert("args".to_string(), json!(cfg.args));
    obj.insert("env".to_string(), json!(cfg.env));
    obj.insert("headers".to_string(), json!(cfg.headers));
    obj.insert("disabled".to_string(), json!(cfg.disabled));
    if let Some(command) = cfg.command.as_deref() {
        obj.insert("command".to_string(), json!(command));
    }
    if let Some(url) = cfg.url.as_deref() {
        obj.insert("url".to_string(), json!(url));
    }
    Value::Object(obj)
}

async fn create_server(State(state): State<Arc<WebState>>, body: Bytes) -> Response {
    let obj = match parse_json_object(&body, "POST /api/mcp/servers") {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let name = match obj.get("name").and_then(Value::as_str).map(str::trim) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => return json_error(StatusCode::BAD_REQUEST, "missing or invalid `name` (expected non-empty string)"),
    };
    if let Err(msg) = validate_server_name(&name) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }

    let _guard = MCP_ADMIN_LOCK.lock().await;
    state.mcp.attach_tool_registry(&state.tools);
    let (project_path, user_path) = settings_paths(&state.mcp.cwd());

    let in_settings = read_entry_from(&project_path, &name).ok().flatten().is_some()
        || read_entry_from(&user_path, &name).ok().flatten().is_some();
    if state.mcp.has_server(&name) || in_settings {
        return json_error(StatusCode::CONFLICT, format!("MCP server `{name}` already exists"));
    }

    let mut entry_obj = Map::new();
    if let Err(msg) = apply_config_fields(&mut entry_obj, &obj) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }
    let cfg = match config_from_entry(&name, &entry_obj) {
        Ok(cfg) => cfg,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let storage_entry = new_entry_storage_json(&cfg);
    if let Err(msg) = write_mcp_entry_to(&user_path, &name, Some(storage_entry)) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }

    match state.mcp.add_server(cfg, state.tools.as_ref()).await {
        Ok(server) => (StatusCode::OK, Json(json!({ "ok": true, "server": server }))).into_response(),
        Err(err) => {
            // Roll back the settings entry so a failed create never leaves a ghost entry behind.
            let _ = write_mcp_entry_to(&user_path, &name, None);
            json_error(StatusCode::BAD_GATEWAY, err)
        }
    }
}

async fn get_server_config(State(state): State<Arc<WebState>>, Path(name): Path<String>) -> Response {
    let (project_path, user_path) = settings_paths(&state.mcp.cwd());
    let runtime_cfg = state.mcp.server_config(&name);
    let layer = resolve_entry_layer(&project_path, &user_path, &name);
    let (_source, scope, raw_entry) = match layer {
        Ok((path, scope, Some(raw))) => (path, scope, Some(raw)),
        Ok((_path, _scope, None)) => (user_path.clone(), "runtime", None),
        Err(msg) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    if runtime_cfg.is_none() && raw_entry.is_none() {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }

    let mut cfg = match &raw_entry {
        Some(raw) => match raw.as_object() {
            Some(map) => match config_from_entry(&name, map) {
                Ok(cfg) => cfg,
                Err(_) => runtime_cfg.clone().unwrap_or_default(),
            },
            None => runtime_cfg.clone().unwrap_or_default(),
        },
        None => runtime_cfg.clone().unwrap_or_default(),
    };
    cfg.name = name.clone();
    let server_info = state.mcp.status_info_for(&name).await.ok();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "name": name,
            "scope": scope,
            "config": config_response_json(&cfg),
            "server": server_info,
        })),
    )
        .into_response()
}

async fn update_server(
    State(state): State<Arc<WebState>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let obj = match parse_json_object(&body, "PATCH /api/mcp/servers/{name}") {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    if let Some(name_val) = obj.get("name") {
        if !name_val.is_null() && name_val.as_str() != Some(name.as_str()) {
            return json_error(
                StatusCode::BAD_REQUEST,
                "renaming MCP servers via PATCH is not supported (`name` must match the path); delete and recreate instead",
            );
        }
    }
    let has_any_field = CONFIG_PATCH_FIELDS.iter().any(|key| obj.contains_key(*key));
    if !has_any_field {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("no updatable fields provided (expected at least one of {})", CONFIG_PATCH_FIELDS.join(", ")),
        );
    }

    let _guard = MCP_ADMIN_LOCK.lock().await;
    state.mcp.attach_tool_registry(&state.tools);
    let (project_path, user_path) = settings_paths(&state.mcp.cwd());
    let (target_path, _scope, existing_raw) = match resolve_entry_layer(&project_path, &user_path, &name) {
        Ok(found) => found,
        Err(msg) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let runtime_cfg = state.mcp.server_config(&name);
    if runtime_cfg.is_none() && existing_raw.is_none() {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }

    // Base object: stored raw entry (preserves headers/env `${ENV}` refs and unknown keys), or
    // the runtime config when the server was not defined in a settings file.
    let mut base_obj: Map<String, Value> = match &existing_raw {
        Some(Value::Object(map)) => map.clone(),
        _ => match &runtime_cfg {
            Some(cfg) => config_response_json(cfg)
                .as_object()
                .cloned()
                .unwrap_or_default(),
            None => Map::new(),
        },
    };
    base_obj.remove("name");
    if let Err(msg) = apply_config_fields(&mut base_obj, &obj) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }
    let cfg = match config_from_entry(&name, &base_obj) {
        Ok(cfg) => cfg,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    base_obj.remove("name");

    if let Err(msg) = write_mcp_entry_to(&target_path, &name, Some(Value::Object(base_obj))) {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
    }

    match state.mcp.update_server(&name, cfg, state.tools.as_ref()).await {
        Ok(server) => (StatusCode::OK, Json(json!({ "ok": true, "server": server }))).into_response(),
        Err(err) if is_unknown_server_error(&err) => {
            json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"))
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, err),
    }
}

async fn delete_server(State(state): State<Arc<WebState>>, Path(name): Path<String>) -> Response {
    let _guard = MCP_ADMIN_LOCK.lock().await;
    state.mcp.attach_tool_registry(&state.tools);
    let (project_path, user_path) = settings_paths(&state.mcp.cwd());

    let project_has = match read_entry_from(&project_path, &name) {
        Ok(entry) => entry.is_some(),
        Err(msg) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
    };
    let user_has = if user_path != project_path {
        match read_entry_from(&user_path, &name) {
            Ok(entry) => entry.is_some(),
            Err(msg) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg),
        }
    } else {
        false
    };
    if !state.mcp.has_server(&name) && !project_has && !user_has {
        return json_error(StatusCode::NOT_FOUND, format!("unknown mcp server `{name}`"));
    }

    // Remove from every layer that defines it so a lower-priority settings.json copy cannot
    // resurrect the server on the next restart.
    if project_has {
        if let Err(msg) = write_mcp_entry_to(&project_path, &name, None) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
    }
    if user_has {
        if let Err(msg) = write_mcp_entry_to(&user_path, &name, None) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
    }

    if state.mcp.has_server(&name) {
        if let Err(err) = state.mcp.remove_server(&name, state.tools.as_ref()).await {
            if !is_unknown_server_error(&err) {
                return json_error(StatusCode::BAD_GATEWAY, err);
            }
        }
    }
    (StatusCode::OK, Json(json!({ "ok": true, "name": name }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::config::Config;
    use crate::mcp::McpManager;
    use crate::mcp::integration_tests::{MockMcpOptions, MockMcpServer};
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    static HOME_ENV_LOCK: &tokio::sync::Mutex<()> =
        &crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK;

    struct EnvRestore(&'static str);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            // SAFETY: guarded by HOME_ENV_LOCK in tests.
            unsafe { std::env::remove_var(self.0) };
        }
    }

    async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let payload = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(payload)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn build_state(dir: &TempDir, mcp: Arc<McpManager>, tools: Arc<ToolRegistry>) -> Arc<WebState> {
        let config = Config {
            model: "test-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        Arc::new(WebState::new(
            config,
            Arc::new(ScriptedProvider::new(Vec::new())),
            tools,
            mcp,
            None,
        ))
    }

    fn read_home_settings(home: &FsPath) -> Value {
        serde_json::from_str(&std::fs::read_to_string(home.join("settings.json")).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn mcp_servers_status_toggle_reconnect_and_redaction() {
        let _home_lock = HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("mcp-api");
        let home = dir.path().join("oxsy-home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("settings.json"),
            r#"{
                "model": "preserve-model",
                "mcp_servers": {
                    "http-mcp": {"url": "http://placeholder", "disabled": false},
                    "other-srv": {"command": "keep-cmd"}
                }
            }"#,
        )
        .unwrap();
        // SAFETY: serialized by HOME_ENV_LOCK and restored on scope exit.
        unsafe { std::env::set_var("OXSY_HOME", &home) };
        let _env_restore = EnvRestore("OXSY_HOME");

        let mock = MockMcpServer::start(MockMcpOptions::default()).await;
        let secret = "SECRET_TOKEN";
        // URL contains query token; headers contain Authorization secret.
        let mut http_cfg = McpServerConfig::http("http-mcp", format!("{}/mcp?token={secret}&mode=fast", mock.url.trim_end_matches("/mcp")));
        http_cfg.headers.insert("Authorization".into(), format!("Bearer {secret}"));
        let off_cfg = McpServerConfig {
            name: "off-http".into(),
            url: Some(format!("http://127.0.0.1:1/mcp?token={secret}")),
            disabled: true,
            ..Default::default()
        };

        let mcp = Arc::new(
            McpManager::connect_servers(vec![http_cfg, off_cfg], 3_000)
                .await
                .with_cwd(dir.path()),
        );
        let mut reg = ToolRegistry::new();
        crate::mcp::manager::register_mcp_tools(&mut reg, &mcp);
        let tools = Arc::new(reg);
        assert!(tools.get("mcp__http-mcp__greet").is_some());

        let state = build_state(&dir, Arc::clone(&mcp), Arc::clone(&tools));
        let app = crate::web::router(state);

        // GET /api/mcp/servers — field completeness + no secret leakage.
        let (status, body) = send(&app, "GET", "/api/mcp/servers", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains(secret), "SECRET_TOKEN leaked in response: {body}");
        assert!(!body.contains("mode=fast"), "query value leaked: {body}");

        let parsed: Value = serde_json::from_str(&body).unwrap();
        let servers = parsed["servers"].as_array().expect("servers array");
        assert_eq!(servers.len(), 2);

        let required_fields = [
            "name", "transport", "target", "enabled", "status", "error", "latency_ms",
            "tools_count", "tools", "prompts_count", "prompts", "has_resources",
        ];
        for server in servers {
            let obj = server.as_object().unwrap();
            for field in required_fields {
                assert!(obj.contains_key(field), "missing field `{field}` in {server}");
            }
            assert!(obj["tools_count"].is_u64());
            assert!(obj["prompts_count"].is_u64());
            assert!(obj["has_resources"].is_boolean());
            assert!(obj["enabled"].is_boolean());
            assert!(server["error"].is_null() || server["error"].is_string());
            assert!(server["latency_ms"].is_null() || server["latency_ms"].is_u64());
        }

        let http_srv = servers.iter().find(|s| s["name"] == "http-mcp").unwrap();
        assert_eq!(http_srv["status"], "connected");
        assert_eq!(http_srv["enabled"], true);
        assert_eq!(http_srv["transport"], "streamable-http");
        assert!(http_srv["target"].as_str().unwrap().contains("token=***"), "{http_srv}");
        assert_eq!(http_srv["tools_count"], 1);
        assert_eq!(http_srv["tools"][0]["name"], "mcp__http-mcp__greet");
        assert!(http_srv["tools"][0]["description"].is_string());
        assert_eq!(http_srv["prompts_count"], 1);
        let prompt_arg = &http_srv["prompts"][0]["arguments"][0];
        assert!(prompt_arg["name"].is_string());
        assert!(prompt_arg["description"].is_string() || prompt_arg["description"].is_null());
        assert!(prompt_arg["required"].is_boolean());

        let off_srv = servers.iter().find(|s| s["name"] == "off-http").unwrap();
        assert_eq!(off_srv["status"], "disabled");
        assert_eq!(off_srv["enabled"], false);

        // Unknown non-MCP api route still falls into JSON 404 (mounting did not break catch-all).
        let (status, _) = send(&app, "GET", "/api/nonexistent-xyz", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Toggle validation: 400 on missing / non-bool `enabled`.
        for bad_body in [json!({}), json!({"enabled": "true"}), json!({"enabled": 1})] {
            let (status, _) = send(&app, "POST", "/api/mcp/servers/http-mcp/toggle", Some(bad_body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "bad body must give 400");
        }
        // Unknown server toggle / reconnect → 404.
        let (status, body) = send(&app, "POST", "/api/mcp/servers/ghost/toggle", Some(json!({"enabled": false}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("unknown mcp server"), "{body}");
        let (status, _) = send(&app, "POST", "/api/mcp/servers/ghost/reconnect", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Disable → status disabled, registry tools removed, settings.json persisted+merged.
        let (status, body) = send(&app, "POST", "/api/mcp/servers/http-mcp/toggle", Some(json!({"enabled": false}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["server"]["status"], "disabled");
        assert_eq!(v["server"]["enabled"], false);
        assert!(!body.contains(secret));
        assert!(tools.get("mcp__http-mcp__greet").is_none(), "registry tool removed on disable");
        assert!(tools.get("list_mcp_resources").is_some(), "non-target tools untouched");

        let settings_text = std::fs::read_to_string(home.join("settings.json")).unwrap();
        let settings: Value = serde_json::from_str(&settings_text).unwrap();
        assert_eq!(settings["mcp_servers"]["http-mcp"]["disabled"], json!(true));
        assert_eq!(settings["model"], json!("preserve-model"));
        assert_eq!(settings["mcp_servers"]["other-srv"]["command"], json!("keep-cmd"));

        // Enable again → connected and registry tools restored.
        let (status, body) = send(&app, "POST", "/api/mcp/servers/http-mcp/toggle", Some(json!({"enabled": true}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["server"]["status"], "connected", "{body}");
        assert!(tools.get("mcp__http-mcp__greet").is_some(), "registry tool restored on enable");

        // Reconnect known → 200 ok:true, unknown → 404 (checked above).
        let (status, body) = send(&app, "POST", "/api/mcp/servers/http-mcp/reconnect", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["server"]["status"], "connected");
        assert!(!body.contains(secret));
    }

    #[tokio::test]
    async fn mcp_crud_create_update_delete_validates_persists_and_manages_tools() {
        let _home_lock = HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("mcp-crud");
        let home = dir.path().join("oxsy-home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("settings.json"),
            r#"{"model":"preserve-model","mcp_servers":{"existing-cli":{"command":"keep-me"}}}"#,
        )
        .unwrap();
        // SAFETY: serialized by HOME_ENV_LOCK and restored on scope exit.
        unsafe { std::env::set_var("OXSY_HOME", &home) };
        let _env_restore = EnvRestore("OXSY_HOME");

        let mock = MockMcpServer::start(MockMcpOptions::default()).await;
        let mcp = Arc::new(
            McpManager::connect_servers(Vec::new(), 3_000)
                .await
                .with_cwd(dir.path()),
        );
        let tools = Arc::new(ToolRegistry::new());
        let state = build_state(&dir, mcp, tools);
        let tools = Arc::clone(&state.tools);
        let app = crate::web::router(state);

        // Validation failures → 400 without touching settings.json.
        for bad in [
            json!({}),
            json!({"name": "   "}),
            json!({"name": "bad name", "command": "x"}),
            json!({"name": "a/b", "command": "x"}),
            json!({"name": "a__b", "command": "x"}),
            json!({"name": "no-cmd-or-url"}),
            json!({"name": "bad-transport", "url": "https://example.com/mcp", "transport": "carrier-pigeon"}),
            json!({"name": "bad-url", "url": "file:///etc/passwd"}),
            json!({"name": "bad-args", "command": "x", "args": "not-a-list"}),
        ] {
            let (status, body) = send(&app, "POST", "/api/mcp/servers", Some(bad.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "expected 400 for {bad}: {body}");
        }

        // Create a disabled stdio server with secret env: settings persisted, env never echoed.
        let (status, body) = send(
            &app,
            "POST",
            "/api/mcp/servers",
            Some(json!({
                "name": "local-tools",
                "transport": "stdio",
                "command": "node",
                "args": ["server.js", "--flag"],
                "env": {"API_TOKEN": "SUPER_SECRET_ENV"},
                "disabled": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("SUPER_SECRET_ENV"), "env secret leaked: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["server"]["status"], "disabled");
        assert_eq!(v["server"]["transport"], "stdio");

        let settings = read_home_settings(&home);
        assert_eq!(settings["model"], json!("preserve-model"));
        assert_eq!(settings["mcp_servers"]["existing-cli"]["command"], json!("keep-me"));
        assert_eq!(settings["mcp_servers"]["local-tools"]["args"], json!(["server.js", "--flag"]));
        assert_eq!(settings["mcp_servers"]["local-tools"]["disabled"], json!(true));
        assert!(settings["mcp_servers"]["local-tools"].get("name").is_none());

        // Duplicate create → 409.
        let (status, _) = send(
            &app,
            "POST",
            "/api/mcp/servers",
            Some(json!({"name": "local-tools", "command": "other"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Create a connected HTTP server from mock URL → tools registered in shared registry.
        let (status, body) = send(
            &app,
            "POST",
            "/api/mcp/servers",
            Some(json!({
                "name": "remote-http",
                "url": mock.url,
                "headers": {"Authorization": "Bearer CRUD_SECRET"}
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("CRUD_SECRET"), "header secret leaked: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["server"]["status"], "connected", "{body}");
        assert_eq!(v["server"]["transport"], "streamable-http");
        assert!(tools.get("mcp__remote-http__greet").is_some(), "MCP tool registered on create");

        // GET config for edit prefill: returns stored headers/command and settings scope.
        let (status, body) = send(&app, "GET", "/api/mcp/servers/remote-http", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let detail: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["scope"], json!("user"));
        assert_eq!(detail["config"]["headers"]["Authorization"], json!("Bearer CRUD_SECRET"));
        assert_eq!(detail["config"]["transport"], json!("streamable-http"));
        let (status, _) = send(&app, "GET", "/api/mcp/servers/ghost", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // PATCH disabled → settings merged (headers preserved!), runtime tools removed.
        let (status, body) = send(
            &app,
            "PATCH",
            "/api/mcp/servers/remote-http",
            Some(json!({"disabled": true})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("CRUD_SECRET"), "PATCH echoed header secret: {body}");
        assert!(tools.get("mcp__remote-http__greet").is_none(), "tools removed on disable via PATCH");
        let settings = read_home_settings(&home);
        assert_eq!(settings["mcp_servers"]["remote-http"]["disabled"], json!(true));
        assert_eq!(
            settings["mcp_servers"]["remote-http"]["headers"]["Authorization"],
            json!("Bearer CRUD_SECRET")
        );
        assert_eq!(settings["model"], json!("preserve-model"));

        // PATCH switch HTTP → stdio (url cleared via empty/null) and reconnect to mock later.
        let (status, body) = send(
            &app,
            "PATCH",
            "/api/mcp/servers/remote-http",
            Some(json!({"disabled": false})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(tools.get("mcp__remote-http__greet").is_some(), "tools restored on re-enable");

        // Bad PATCH bodies leave existing settings intact.
        for bad in [
            json!({}),
            json!({"name": "renamed"}),
            json!({"args": "not-array"}),
            json!({"command": 123}),
            json!({"transport": "http", "url": "ftp://bad"}),
        ] {
            let (status, _) = send(&app, "PATCH", "/api/mcp/servers/remote-http", Some(bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let (status, _) = send(&app, "PATCH", "/api/mcp/servers/ghost", Some(json!({"disabled": true}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(&app, "PATCH", "/api/mcp/servers/local-tools", Some(json!({"args": ["server.js", "--updated"]}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(read_home_settings(&home)["mcp_servers"]["local-tools"]["args"], json!(["server.js", "--updated"]));

        // Switch remote-http to stdio command (invalid binary fails connect → status failed, url cleared).
        let (status, body) = send(
            &app,
            "PATCH",
            "/api/mcp/servers/remote-http",
            Some(json!({"command": "definitely-missing-binary-oxsy", "url": null})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let settings = read_home_settings(&home);
        assert!(settings["mcp_servers"]["remote-http"].get("url").is_none(), "url cleared on switch to stdio");

        // DELETE removes runtime server + tools + settings entry (and only its own entry).
        let (status, body) = send(&app, "DELETE", "/api/mcp/servers/remote-http", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(tools.get("mcp__remote-http__greet").is_none());
        let settings = read_home_settings(&home);
        assert!(settings["mcp_servers"].get("remote-http").is_none());
        assert!(settings["mcp_servers"].get("local-tools").is_some());
        assert!(settings["mcp_servers"].get("existing-cli").is_some());

        let (status, _) = send(&app, "DELETE", "/api/mcp/servers/remote-http", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(&app, "DELETE", "/api/mcp/servers/local-tools", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(read_home_settings(&home)["mcp_servers"].get("local-tools").is_none());
    }

    #[tokio::test]
    async fn mcp_crud_respects_project_layer_and_deletes_from_both_layers() {
        let _home_lock = HOME_ENV_LOCK.lock().await;
        let dir = TempDir::new("mcp-crud-layers");
        let home = dir.path().join("oxsy-home");
        let project_cfg_dir = dir.path().join(".0xsy");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project_cfg_dir).unwrap();
        std::fs::write(
            home.join("settings.json"),
            r#"{"mcp_servers":{"shared":{"command":"user-cmd","args":["u"]},"user-only":{"command":"u-only"},"both":{"command":"user-copy"}}}"#,
        )
        .unwrap();
        std::fs::write(
            project_cfg_dir.join("settings.json"),
            r#"{"mcp_servers":{"shared":{"command":"proj-cmd","disabled":true},"proj-only":{"command":"p-only"},"both":{"command":"proj-copy"}}}"#,
        )
        .unwrap();
        // SAFETY: serialized by HOME_ENV_LOCK and restored on scope exit.
        unsafe { std::env::set_var("OXSY_HOME", &home) };
        let _env_restore = EnvRestore("OXSY_HOME");

        let mcp = Arc::new(
            McpManager::connect_servers(
                vec![McpServerConfig {
                    name: "shared".into(),
                    command: Some("proj-cmd".into()),
                    disabled: true,
                    ..Default::default()
                }],
                3_000,
            )
            .await
            .with_cwd(dir.path()),
        );
        let tools = Arc::new(ToolRegistry::new());
        let app = crate::web::router(build_state(&dir, mcp, tools));

        // GET config reports project scope for project-defined server.
        let (status, body) = send(&app, "GET", "/api/mcp/servers/shared", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["scope"], json!("project"));

        // PATCH on project-defined server edits project settings, not user settings.
        let (status, _) = send(
            &app,
            "PATCH",
            "/api/mcp/servers/shared",
            Some(json!({"args": ["-y", "pkg"]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let proj_settings: Value = serde_json::from_str(
            &std::fs::read_to_string(project_cfg_dir.join("settings.json")).unwrap(),
        )
        .unwrap();
        let user_settings = read_home_settings(&home);
        assert_eq!(proj_settings["mcp_servers"]["shared"]["args"], json!(["-y", "pkg"]));
        assert_eq!(proj_settings["mcp_servers"]["shared"]["disabled"], json!(true));
        assert_eq!(user_settings["mcp_servers"]["shared"]["command"], json!("user-cmd"));
        assert_eq!(user_settings["mcp_servers"]["shared"]["args"], json!(["u"]));

        // DELETE removes from BOTH user and project layers so nothing resurrects on restart.
        let (status, _) = send(&app, "DELETE", "/api/mcp/servers/shared", None).await;
        assert_eq!(status, StatusCode::OK);
        let proj_settings: Value = serde_json::from_str(
            &std::fs::read_to_string(project_cfg_dir.join("settings.json")).unwrap(),
        )
        .unwrap();
        let user_settings = read_home_settings(&home);
        assert!(proj_settings["mcp_servers"].get("shared").is_none());
        assert!(user_settings["mcp_servers"].get("shared").is_none());
        assert!(proj_settings["mcp_servers"].get("proj-only").is_some());
        assert!(user_settings["mcp_servers"].get("user-only").is_some());
    }
}
