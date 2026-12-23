//! `GET /api/config` and `PUT /api/config` — read and persist user-facing settings safely.
//!
//! - `GET` overlays whitelisted fields from user `settings.json` onto `state.config` (so saved
//!   changes show up immediately on subsequent GETs without mutating the shared `Arc<WebState>`).
//! - `PUT` accepts a partial JSON object patch; only whitelisted keys are validated and merged
//!   into `settings.json` (atomically), preserving unrelated user settings such as `mcp_servers`,
//!   hooks and custom keys. Secrets (`api_key`) and `base_url` are never accepted or returned.

use crate::config::{Config, normalize_reasoning_effort};
use crate::permissions::PermissionMode;
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// JSON key for the backup LLM model chain array (matches `Config` and `FileSettings`).
const EXTRA_MODELS_KEY: &str = "llm_fallback_models";

/// Whitelist of settings keys accepted by `PUT /api/config` and written to `settings.json`
/// (every key matches its `FileSettings` field name). `cwd` is read-only and intentionally absent.
pub const WHITELIST_KEYS: [&str; 18] = [
    "model",
    "permission_mode",
    "reasoning_effort",
    "max_turns",
    "max_tokens",
    "auto_compact",
    "microcompact",
    "auto_compact_threshold_tokens",
    "memory_auto_extract",
    "memory_auto_consolidate",
    "bash_timeout_ms",
    "browser_headless",
    "browser_idle_timeout_ms",
    "browser_block_private",
    "llm_max_retries",
    "llm_retry_base_ms",
    "llm_retry_max_ms",
    EXTRA_MODELS_KEY,
];

/// Public configuration view (never includes `api_key` or `base_url`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConfigJson {
    pub model: String,
    pub cwd: String,
    pub permission_mode: String,
    pub reasoning_effort: String,
    pub max_turns: u32,
    pub max_tokens: i64,
    pub auto_compact: bool,
    pub microcompact: bool,
    pub auto_compact_threshold_tokens: usize,
    pub memory_auto_extract: bool,
    pub memory_auto_consolidate: bool,
    pub bash_timeout_ms: u64,
    pub browser_headless: bool,
    pub browser_idle_timeout_ms: u64,
    pub browser_block_private: bool,
    pub llm_max_retries: usize,
    pub llm_retry_base_ms: u64,
    pub llm_retry_max_ms: u64,
    pub llm_fallback_models: Vec<String>,
}

impl ConfigJson {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            model: cfg.model.clone(),
            cwd: cfg.cwd.to_string_lossy().into_owned(),
            permission_mode: cfg.permission_mode.as_str().to_string(),
            reasoning_effort: cfg
                .reasoning_effort
                .clone()
                .unwrap_or_else(|| crate::config::DEFAULT_REASONING_EFFORT.to_string()),
            max_turns: cfg.max_turns,
            max_tokens: cfg.max_tokens,
            auto_compact: cfg.auto_compact,
            microcompact: cfg.microcompact,
            auto_compact_threshold_tokens: cfg.auto_compact_threshold_tokens,
            memory_auto_extract: cfg.memory_auto_extract,
            memory_auto_consolidate: cfg.memory_auto_consolidate,
            bash_timeout_ms: cfg.bash_timeout_ms,
            browser_headless: cfg.browser_headless,
            browser_idle_timeout_ms: cfg.browser_idle_timeout_ms,
            browser_block_private: cfg.browser_block_private,
            llm_max_retries: cfg.llm_max_retries,
            llm_retry_base_ms: cfg.llm_retry_base_ms,
            llm_retry_max_ms: cfg.llm_retry_max_ms,
            llm_fallback_models: cfg.llm_fallback_models.clone(),
        }
    }
}

/// Default user settings file path (`<OXSY_HOME>/settings.json`).
pub fn default_settings_path() -> PathBuf {
    crate::config::oxsy_home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("settings.json")
}

/// Routes for `GET` / `PUT` `/api/config` using the default user settings path.
pub fn router() -> Router<Arc<WebState>> {
    router_with_path(default_settings_path())
}

/// Routes with an explicit settings file path (used by tests to isolate from the real home dir).
pub fn router_with_path(settings_path: PathBuf) -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/config", axum::routing::get(get_config).put(put_config))
        .layer(Extension(settings_path))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn validate_value(key: &str, value: &Value) -> Result<Value, String> {
    match key {
        "model" => {
            let s = value
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "model must be a non-empty string".to_string())?;
            Ok(json!(s))
        }
        "permission_mode" => {
            let s = value.as_str().ok_or_else(|| {
                "permission_mode must be one of default, acceptEdits, plan, bypassPermissions, dontAsk"
                    .to_string()
            })?;
            let mode: PermissionMode = s.parse().map_err(|e: String| e.to_string())?;
            Ok(json!(mode.as_str()))
        }
        "reasoning_effort" => {
            let s = value.as_str().ok_or_else(|| {
                "reasoning_effort must be one of none, low, medium, high, xhigh, max".to_string()
            })?;
            let level = normalize_reasoning_effort(s).ok_or_else(|| {
                format!("reasoning_effort must be one of none, low, medium, high, xhigh, max (got {s:?})")
            })?;
            Ok(json!(level))
        }
        "max_turns" => match value.as_u64().filter(|v| *v >= 1 && *v <= u64::from(u32::MAX)) {
            Some(v) => Ok(json!(v)),
            None => Err("max_turns must be an integer >= 1".to_string()),
        },
        "max_tokens" => match value.as_i64().filter(|v| *v >= 256) {
            Some(v) => Ok(json!(v)),
            None => Err("max_tokens must be an integer >= 256".to_string()),
        },
        "auto_compact"
        | "microcompact"
        | "memory_auto_extract"
        | "memory_auto_consolidate"
        | "browser_headless"
        | "browser_block_private" => value
            .as_bool()
            .map(|b| json!(b))
            .ok_or_else(|| format!("{key} must be a boolean")),
        "auto_compact_threshold_tokens" => match value
            .as_u64()
            .filter(|v| *v >= 1000 && *v <= usize::MAX as u64)
        {
            Some(v) => Ok(json!(v)),
            None => Err("auto_compact_threshold_tokens must be an integer >= 1000".to_string()),
        },
        "bash_timeout_ms" => match value.as_u64().filter(|v| *v >= 1000) {
            Some(v) => Ok(json!(v)),
            None => Err("bash_timeout_ms must be an integer >= 1000".to_string()),
        },
        "browser_idle_timeout_ms" => value
            .as_u64()
            .map(|v| json!(v))
            .ok_or_else(|| "browser_idle_timeout_ms must be a non-negative integer".to_string()),
        "llm_max_retries" => match value.as_u64().filter(|v| *v <= 20) {
            Some(v) => Ok(json!(v)),
            None => Err("llm_max_retries must be an integer between 0 and 20".to_string()),
        },
        "llm_retry_base_ms" | "llm_retry_max_ms" => value
            .as_u64()
            .map(|v| json!(v))
            .ok_or_else(|| format!("{key} must be a non-negative integer")),
        EXTRA_MODELS_KEY => {
            let arr = value.as_array().ok_or_else(|| {
                format!("{EXTRA_MODELS_KEY} must be an array of model name strings")
            })?;
            let mut models = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    format!("{EXTRA_MODELS_KEY} must be an array of model name strings")
                })?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    models.push(trimmed.to_string());
                }
            }
            Ok(json!(models))
        }
        _ => Err(format!("unsupported key {key}")),
    }
}

/// Validate and normalize only whitelisted keys in `patch`. Unknown keys, `cwd`, `api_key` and
/// `base_url` are ignored (never returned, never persisted). Invalid whitelisted values error.
pub fn validate_patch(patch: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (key, value) in patch {
        if !WHITELIST_KEYS.contains(&key.as_str()) {
            continue;
        }
        let v = validate_value(key, value)?;
        out.insert(key.clone(), v);
    }
    Ok(out)
}

/// Apply settings values from `map` onto `base` (lenient per-key, mirroring `Config::resolve`).
/// Only whitelisted keys are considered; `cwd` and unknown keys never modify `base`.
pub fn apply_settings_map_to_config(base: &mut Config, map: &Map<String, Value>) {
    for (key, value) in map {
        match key.as_str() {
            "model" => {
                if let Some(s) = value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    base.model = s.to_string();
                }
            }
            "permission_mode" => {
                if let Some(mode) = value
                    .as_str()
                    .and_then(|s| s.parse::<PermissionMode>().ok())
                {
                    base.permission_mode = mode;
                }
            }
            "reasoning_effort" => {
                if let Some(level) = value.as_str().and_then(normalize_reasoning_effort) {
                    base.reasoning_effort = Some(level.to_string());
                }
            }
            "max_turns" => {
                if let Some(n) = value.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    base.max_turns = n;
                }
            }
            "max_tokens" => {
                if let Some(n) = value.as_i64() {
                    base.max_tokens = n;
                }
            }
            "auto_compact" => {
                if let Some(b) = value.as_bool() {
                    base.auto_compact = b;
                }
            }
            "microcompact" => {
                if let Some(b) = value.as_bool() {
                    base.microcompact = b;
                }
            }
            "auto_compact_threshold_tokens" => {
                if let Some(n) = value.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    base.auto_compact_threshold_tokens = n;
                }
            }
            "memory_auto_extract" => {
                if let Some(b) = value.as_bool() {
                    base.memory_auto_extract = b;
                }
            }
            "memory_auto_consolidate" => {
                if let Some(b) = value.as_bool() {
                    base.memory_auto_consolidate = b;
                }
            }
            "bash_timeout_ms" => {
                if let Some(n) = value.as_u64() {
                    base.bash_timeout_ms = n;
                }
            }
            "browser_headless" => {
                if let Some(b) = value.as_bool() {
                    base.browser_headless = b;
                }
            }
            "browser_idle_timeout_ms" => {
                if let Some(n) = value.as_u64() {
                    base.browser_idle_timeout_ms = n;
                }
            }
            "browser_block_private" => {
                if let Some(b) = value.as_bool() {
                    base.browser_block_private = b;
                }
            }
            "llm_max_retries" => {
                if let Some(n) = value.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    base.llm_max_retries = n;
                }
            }
            "llm_retry_base_ms" => {
                if let Some(n) = value.as_u64() {
                    base.llm_retry_base_ms = n;
                }
            }
            "llm_retry_max_ms" => {
                if let Some(n) = value.as_u64() {
                    base.llm_retry_max_ms = n;
                }
            }
            EXTRA_MODELS_KEY => {
                if let Some(arr) = value.as_array() {
                    let mut models = Vec::new();
                    let mut all_strings = true;
                    for item in arr {
                        match item.as_str() {
                            Some(s) => {
                                let t = s.trim();
                                if !t.is_empty() {
                                    models.push(t.to_string());
                                }
                            }
                            None => {
                                all_strings = false;
                                break;
                            }
                        }
                    }
                    if all_strings {
                        base.llm_fallback_models = models;
                    }
                }
            }
            _ => {}
        }
    }
}

fn read_settings_object(settings_path: &Path) -> Result<Option<Map<String, Value>>, String> {
    let text = match std::fs::read_to_string(settings_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read settings {}: {e}", settings_path.display())),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("invalid settings JSON in {}: {e}", settings_path.display()))?;
    match value {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(format!(
            "settings file {} root must be a JSON object",
            settings_path.display()
        )),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_string());
    let tmp = path.with_file_name(format!(".{fname}.tmp-{}", uuid::Uuid::new_v4().simple()));
    if let Err(e) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Merge whitelisted patch keys into `settings_path` (preserving all other existing keys such as
/// `mcp_servers`, hooks, `base_url`, custom keys) and write atomically via temp file + rename.
pub fn write_user_settings(
    settings_path: &Path,
    patch: &Map<String, Value>,
) -> Result<(), String> {
    let clean = validate_patch(patch)?;
    if clean.is_empty() && settings_path.exists() {
        return Ok(());
    }
    let mut root_obj = read_settings_object(settings_path)?.unwrap_or_default();
    for (k, v) in clean {
        root_obj.insert(k, v);
    }
    let mut bytes =
        serde_json::to_vec_pretty(&Value::Object(root_obj)).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    if let Some(parent) = settings_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create settings dir {}: {e}", parent.display()))?;
        }
    }
    atomic_write(settings_path, &bytes)
        .map_err(|e| format!("cannot write settings {}: {e}", settings_path.display()))
}

/// Effective config = `base` + whitelisted overrides from `settings_path` on disk.
pub fn effective_config(base: &Config, settings_path: &Path) -> Config {
    let mut cfg = base.clone();
    if let Ok(Some(map)) = read_settings_object(settings_path) {
        apply_settings_map_to_config(&mut cfg, &map);
    }
    cfg.cwd = base.cwd.clone();
    cfg
}

async fn get_config(
    State(state): State<Arc<WebState>>,
    Extension(settings_path): Extension<PathBuf>,
) -> Response {
    let cfg = effective_config(&state.config, &settings_path);
    (StatusCode::OK, Json(ConfigJson::from_config(&cfg))).into_response()
}

async fn put_config(
    State(state): State<Arc<WebState>>,
    Extension(settings_path): Extension<PathBuf>,
    body: Bytes,
) -> Response {
    let value: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")),
    };
    let Some(obj) = value.as_object() else {
        return json_error(StatusCode::BAD_REQUEST, "request body must be a JSON object");
    };
    let clean = match validate_patch(obj) {
        Ok(c) => c,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    if !clean.is_empty() {
        if let Err(msg) = write_user_settings(&settings_path, &clean) {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
    }
    let cfg = effective_config(&state.config, &settings_path);
    let mut out = serde_json::to_value(ConfigJson::from_config(&cfg)).unwrap_or_else(|_| json!({}));
    if let Some(m) = out.as_object_mut() {
        m.insert("saved".to_string(), Value::Bool(true));
    }
    (StatusCode::OK, Json(out)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::mcp::McpManager;
    use crate::tools::ToolRegistry;
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn base_config(dir: &TempDir) -> Config {
        Config {
            model: "runtime-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            api_key: Some("super-secret-key-must-not-leak".into()),
            base_url: Some("https://internal-gateway.example/v1".into()),
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        }
    }

    fn make_app(dir: &TempDir, settings_path: PathBuf) -> axum::Router {
        let state = Arc::new(WebState::new(
            base_config(dir),
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        router_with_path(settings_path).with_state(state)
    }

    async fn req(
        app: &axum::Router,
        method: &str,
        uri: &str,
        body: &[u8],
    ) -> (StatusCode, Value) {
        let r = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_vec()))
            .unwrap();
        let res = app.clone().oneshot(r).await.unwrap();
        let st = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (st, val)
    }

    #[test]
    fn config_json_has_all_keys_and_no_secrets() {
        let dir = TempDir::new("cfg-shape");
        let cfg = base_config(&dir);
        let v = serde_json::to_value(ConfigJson::from_config(&cfg)).unwrap();
        let expected = [
            "model",
            "cwd",
            "permission_mode",
            "reasoning_effort",
            "max_turns",
            "max_tokens",
            "auto_compact",
            "microcompact",
            "auto_compact_threshold_tokens",
            "memory_auto_extract",
            "memory_auto_consolidate",
            "bash_timeout_ms",
            "browser_headless",
            "browser_idle_timeout_ms",
            "browser_block_private",
            "llm_max_retries",
            "llm_retry_base_ms",
            "llm_retry_max_ms",
            "llm_fallback_models",
        ];
        for key in expected {
            assert!(v.get(key).is_some(), "missing {key} in {v}");
        }
        assert_eq!(v.as_object().unwrap().len(), expected.len());
        assert!(v.get("api_key").is_none());
        assert!(v.get("base_url").is_none());
        assert_eq!(v["permission_mode"], "bypassPermissions");
        assert_eq!(v["reasoning_effort"], "none");
        assert!(v["llm_fallback_models"].is_array());
        assert_eq!(v["cwd"], dir.path().to_string_lossy().to_string());
    }

    #[test]
    fn write_settings_preserves_other_keys_and_matches_file_settings() {
        let dir = TempDir::new("cfg-write");
        let path = dir.path().join("settings.json");
        let initial = json!({
            "model": "old-model",
            "mcp_servers": {"fs": {"command": "npx", "args": ["-y", "mcp-fs"]}},
            "hooks": {"PreToolUse": []},
            "custom_user_key": {"nested": [1, 2, 3]},
            "base_url": "https://user-kept.example"
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&initial).unwrap()).unwrap();

        let patch: Map<String, Value> = serde_json::from_value(json!({
            "model": "new-model",
            "permission_mode": "plan",
            "reasoning_effort": "high",
            "max_turns": 9,
            "max_tokens": 4096,
            "auto_compact": false,
            "microcompact": true,
            "auto_compact_threshold_tokens": 100_000,
            "memory_auto_extract": false,
            "memory_auto_consolidate": false,
            "bash_timeout_ms": 60_000,
            "browser_headless": false,
            "browser_idle_timeout_ms": 0,
            "browser_block_private": false,
            "llm_max_retries": 2,
            "llm_retry_base_ms": 250,
            "llm_retry_max_ms": 5_000,
            "llm_fallback_models": [" backup-1 ", "backup-2"],
            "cwd": "/should/not/change",
            "api_key": "sk-must-not-write",
            "base_url": "https://evil.example",
            "mcp_servers": {},
            "unknown_key": 123
        }))
        .unwrap();

        write_user_settings(&path, &patch).unwrap();

        let raw: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["mcp_servers"], initial["mcp_servers"]);
        assert_eq!(raw["hooks"], initial["hooks"]);
        assert_eq!(raw["custom_user_key"], initial["custom_user_key"]);
        assert_eq!(raw["base_url"], "https://user-kept.example");
        assert!(raw.get("api_key").is_none());
        assert!(raw.get("cwd").is_none());
        assert!(raw.get("unknown_key").is_none());

        // Compatible with FileSettings deserialization used by Config::load.
        let fs: crate::config::FileSettings = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(fs.model.as_deref(), Some("new-model"));
        assert_eq!(fs.permission_mode, Some(PermissionMode::Plan));
        assert_eq!(fs.max_turns, Some(9));
        assert_eq!(fs.llm_retry_max_ms, Some(5_000));
        assert_eq!(
            fs.llm_fallback_models.unwrap(),
            vec!["backup-1".to_string(), "backup-2".to_string()]
        );

        let base = base_config(&dir);
        let effective = effective_config(&base, &path);
        assert_eq!(effective.model, "new-model");
        assert_eq!(effective.permission_mode, PermissionMode::Plan);
        assert_eq!(effective.reasoning_effort.as_deref(), Some("high"));
        assert_eq!(effective.max_turns, 9);
        assert!(!effective.memory_auto_extract);
        assert!(!effective.memory_auto_consolidate);
        assert_eq!(effective.browser_idle_timeout_ms, 0);
        assert_eq!(effective.llm_max_retries, 2);
        assert_eq!(effective.llm_fallback_models, vec!["backup-1", "backup-2"]);
        assert_eq!(effective.cwd, base.cwd);
        assert_eq!(effective.base_url.as_deref(), Some("https://internal-gateway.example/v1"));

        // Pure in-memory patch merge works without touching disk.
        let mut pure = base.clone();
        apply_settings_map_to_config(&mut pure, &validate_patch(&patch).unwrap());
        assert_eq!(pure.model, "new-model");
        assert_eq!(pure.max_turns, 9);
        assert_eq!(pure.cwd, base.cwd);
    }

    #[test]
    fn invalid_values_are_rejected() {
        let bad_cases = [
            json!({"permission_mode": "superuser"}),
            json!({"permission_mode": 123}),
            json!({"max_turns": 0}),
            json!({"max_turns": -2}),
            json!({"max_turns": 1.5}),
            json!({"max_tokens": 100}),
            json!({"max_tokens": -100}),
            json!({"auto_compact_threshold_tokens": 999}),
            json!({"bash_timeout_ms": 50}),
            json!({"llm_max_retries": 21}),
            json!({"llm_max_retries": -1}),
            json!({"reasoning_effort": "ultra"}),
            json!({"auto_compact": "yes"}),
            json!({"memory_auto_extract": "yes"}),
            json!({"memory_auto_consolidate": 1}),
            json!({"model": ""}),
            json!({"llm_fallback_models": "not-a-list"}),
            json!({"llm_fallback_models": [123]}),
        ];
        for c in bad_cases {
            let obj = c.as_object().unwrap().clone();
            assert!(validate_patch(&obj).is_err(), "should reject {c}");
        }
        // Boundary valids.
        for good in [
            json!({"permission_mode": "bypassPermissions"}),
            json!({"permission_mode": "dontAsk"}),
            json!({"max_turns": 1}),
            json!({"max_tokens": 256}),
            json!({"auto_compact_threshold_tokens": 1000}),
            json!({"bash_timeout_ms": 1000}),
            json!({"llm_max_retries": 0}),
            json!({"llm_max_retries": 20}),
            json!({"browser_idle_timeout_ms": 0}),
        ] {
            assert!(validate_patch(good.as_object().unwrap()).is_ok(), "should accept {good}");
        }
    }

    #[tokio::test]
    async fn router_get_put_persist_and_validation_status_codes() {
        let dir = TempDir::new("cfg-router");
        let settings_path = dir.path().join("home").join("settings.json");
        std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        std::fs::write(
            &settings_path,
            br#"{"mcp_servers":{"keepme":{"command":"true"}},"custom":"untouched"}"#,
        )
        .unwrap();
        let before = std::fs::read_to_string(&settings_path).unwrap();
        let app = make_app(&dir, settings_path.clone());

        let (st, v) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK);
        assert!(v.get("api_key").is_none() && v.get("base_url").is_none());
        assert_eq!(v["model"], "runtime-model");
        assert!(v["llm_fallback_models"].is_array());

        // Valid partial PUT.
        let patch = json!({
            "model": "saved-model-xyz",
            "permission_mode": "acceptEdits",
            "max_turns": 12,
            "llm_fallback_models": ["alt-a", "alt-b"],
            "cwd": "/ignored-cwd",
            "unknown": "ignored",
            "api_key": "should-not-write"
        });
        let (st, pv) = req(&app, "PUT", "/api/config", serde_json::to_string(&patch).unwrap().as_bytes()).await;
        assert_eq!(st, StatusCode::OK, "{pv}");
        assert_eq!(pv["saved"], true);
        assert_eq!(pv["model"], "saved-model-xyz");
        assert_eq!(pv["permission_mode"], "acceptEdits");
        assert_eq!(pv["max_turns"], 12);
        assert_eq!(pv["cwd"], v["cwd"]);

        // Subsequent GET reflects saved values identically.
        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK);
        for key in ["model", "permission_mode", "max_turns", "llm_fallback_models", "cwd"] {
            assert_eq!(gv[key], pv[key], "key {key} mismatch after PUT then GET");
        }
        let after_raw: Value = serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(after_raw["mcp_servers"]["keepme"]["command"], "true");
        assert_eq!(after_raw["custom"], "untouched");
        assert!(after_raw.get("api_key").is_none());
        assert!(after_raw.get("unknown").is_none());
        assert!(after_raw.get("cwd").is_none());

        // Invalid PUTs -> 400 and settings file untouched.
        for bad in [
            json!({"permission_mode": "nope"}),
            json!({"max_turns": 0}),
            json!({"max_tokens": -1}),
            json!([1, 2, 3]),
            json!("string-body"),
            Value::Null,
        ] {
            let (st, ev) = req(
                &app,
                "PUT",
                "/api/config",
                serde_json::to_string(&bad).unwrap().as_bytes(),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad}: {ev}");
            assert!(ev["error"].is_string());
        }
        let (st, _) = req(&app, "PUT", "/api/config", b"{not valid json").await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let unchanged = std::fs::read_to_string(&settings_path).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&unchanged).unwrap()["model"],
            "saved-model-xyz"
        );
        assert_ne!(before, unchanged);

        // Fresh nonexistent settings file is not created on failed validation.
        let missing_path = dir.path().join("nonexistent-dir").join("settings.json");
        let app2 = make_app(&dir, missing_path.clone());
        let (st, _) = req(&app2, "PUT", "/api/config", br#"{"max_turns":0}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(!missing_path.exists());
    }
}
