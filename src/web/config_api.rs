//! `GET /api/config` and `PUT /api/config` — read, hot-reload and persist user-facing settings.
//!
//! - Effective configuration follows [`Config::resolve`] precedence: environment variables >
//!   project `<cwd>/.0xsy/settings.json` > user `<settings_path>` > untouched startup base
//!   fields (never applying user settings over an already-merged env/project value).
//! - `GET` returns that effective view from the current runtime configuration.
//! - `PUT` accepts a partial JSON object patch; only whitelisted keys are validated and merged
//!   into `settings.json` (atomically), preserving unrelated user settings such as `mcp_servers`,
//!   hooks and custom keys. Secrets (`api_key`) and `base_url` are never accepted or returned.
//!   After writing, the effective runtime config in [`WebState`] is updated and reused/next
//!   session `AgentContext`s are synchronized so subsequent runs use the new values.
//!
//! Hot-reload: every whitelisted setting takes effect without restarting the service. Model
//! settings (`max_tokens`, `llm_max_retries`, `llm_retry_base_ms`, `llm_retry_max_ms`,
//! `llm_fallback_models`) are re-read before every model request; `browser_idle_timeout_ms`
//! is read on every sweeper tick; `browser_block_private` (and the rest of the URL policy) is
//! read on every browser request and pushed to running browser instances via `set_policy`.
//! `browser_headless` only applies to newly started browser instances (already running
//! instances keep their mode), so it stays the only key reported under `restart_required`.

use crate::config::{
    Config, FileSettings, MIN_MAX_RESULT_SIZE_CHARS, ModelLimits, normalize_reasoning_effort,
};
use crate::hooks::HookSettings;
use crate::permissions::{PermissionMode, PermissionSettings};
use crate::tools::risk::RiskGateSettings;
use crate::providers::ModelCatalogEntry;
use crate::web::WebState;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// JSON key for the backup LLM model chain array (matches `Config` and `FileSettings`).
const EXTRA_MODELS_KEY: &str = "llm_fallback_models";

/// Serializes read-modify-write updates of the user settings file so concurrent `PUT /api/config`
/// requests cannot lose each other's keys.
static SETTINGS_IO_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serializes whole `PUT /api/config` transactions (validate → probe provider → hot reload →
/// write disk) so two concurrent patches cannot interleave validation and persistence.
static PUT_CONFIG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Whitelist of settings keys accepted by `PUT /api/config` and written to `settings.json`
/// (every key matches its `FileSettings` field name). `cwd` is read-only and intentionally absent.
pub const WHITELIST_KEYS: [&str; 36] = [
    "model",
    "provider",
    "permission_mode",
    "reasoning_effort",
    "max_turns",
    "subagent_max_turns",
    "max_tokens",
    "max_result_size_chars",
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
    "hooks",
    "permissions",
    "risk_gate",
    "model_limits",
    "asset_rate_per_sec",
    "auto_add_dictionary",
    "fofa_key",
    "quake_key",
    "yingtu_key",
    "shodan_key",
    "fengniao_key",
    "log_retention_days",
    "project_env_enabled",
    "project_env_image",
    "project_env_idle_minutes",
];

/// 平台 Key 的只读状态视图：只返回是否已设置与末 4 位提示，绝不返回明文。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProviderKeyStatus {
    pub configured: bool,
    pub hint: String,
}

impl ProviderKeyStatus {
    /// 从原始值计算状态；`hint` 为末 4 位（未设置时为空字符串）。
    pub fn from_key(raw: Option<&str>) -> Self {
        let trimmed = raw.map(str::trim).filter(|value| !value.is_empty());
        match trimmed {
            Some(key) => {
                let chars: Vec<char> = key.chars().collect();
                let start = chars.len().saturating_sub(4);
                Self {
                    configured: true,
                    hint: chars[start..].iter().collect(),
                }
            }
            None => Self { configured: false, hint: String::new() },
        }
    }
}

/// 公共配置视图的字段集合（`config_json_has_all_keys_and_no_secrets` 校验）。
#[allow(dead_code)]
pub const CONFIG_JSON_FIELDS: &[&str] = &[
    "model",
    "provider",
    "cwd",
    "permission_mode",
    "reasoning_effort",
    "max_turns",
    "subagent_max_turns",
    "max_tokens",
    "max_result_size_chars",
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
    "hooks",
    "permissions",
    "risk_gate",
    "model_limits",
    "asset_rate_per_sec",
    "auto_add_dictionary",
    "fofa_key",
    "quake_key",
    "yingtu_key",
    "shodan_key",
    "fengniao_key",
    "log_retention_days",
    "project_env_enabled",
    "project_env_image",
    "project_env_idle_minutes",
];

/// Public configuration view (never includes `api_key` or `base_url`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConfigJson {
    pub model: String,
    pub provider: String,
    pub cwd: String,
    pub permission_mode: String,
    pub reasoning_effort: String,
    pub max_turns: u32,
    pub subagent_max_turns: u32,
    pub max_tokens: i64,
    pub max_result_size_chars: usize,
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
    pub hooks: HookSettings,
    pub permissions: PermissionSettings,
    /// Dangerous-operation gate settings (master switch, strictness level, exempt paths).
    pub risk_gate: RiskGateSettings,
    /// Per-model context-window overrides (`context_window` / optional `max_output_tokens`).
    pub model_limits: HashMap<String, ModelLimits>,
    /// Asset collection per-target request rate (positive integer, default 20).
    pub asset_rate_per_sec: u32,
    /// Whether extracted dictionary words are automatically added to the dictionary (default true).
    pub auto_add_dictionary: bool,
    /// Mapping-platform API key statuses: `{configured, hint}` only (never plaintext).
    pub fofa_key: ProviderKeyStatus,
    pub quake_key: ProviderKeyStatus,
    pub yingtu_key: ProviderKeyStatus,
    pub shodan_key: ProviderKeyStatus,
    /// Fengniao (riskbird) key status; reflects config-file key or `FN_API_KEY` fallback.
    pub fengniao_key: ProviderKeyStatus,
    /// Log center retention period in days (positive integer, default 30).
    pub log_retention_days: u32,
    /// Whether per-project container environments are enabled (default true).
    pub project_env_enabled: bool,
    /// Base image name for per-project containers.
    pub project_env_image: String,
    /// Idle minutes before auto-pausing a container (0 disables).
    pub project_env_idle_minutes: u64,
}

impl ConfigJson {
    pub fn from_config(cfg: &Config) -> Self {
        let provider = cfg.provider.clone().unwrap_or_else(|| {
            if cfg.model.trim().starts_with("openai/") {
                "openai".to_string()
            } else {
                "anthropic".to_string()
            }
        });
        Self {
            model: cfg.model.clone(),
            provider,
            cwd: cfg.cwd.to_string_lossy().into_owned(),
            permission_mode: cfg.permission_mode.as_str().to_string(),
            reasoning_effort: cfg
                .reasoning_effort
                .clone()
                .unwrap_or_else(|| crate::config::DEFAULT_REASONING_EFFORT.to_string()),
            max_turns: cfg.max_turns,
            subagent_max_turns: cfg.subagent_max_turns,
            max_tokens: cfg.max_tokens,
            max_result_size_chars: cfg.max_result_size_chars,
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
            hooks: cfg.hooks.clone(),
            permissions: cfg.permissions.clone(),
            risk_gate: cfg.risk_gate.clone(),
            model_limits: cfg.model_limits.clone(),
            asset_rate_per_sec: cfg.asset_rate_per_sec,
            auto_add_dictionary: cfg.auto_add_dictionary,
            fofa_key: ProviderKeyStatus::from_key(cfg.fofa_key.as_deref()),
            quake_key: ProviderKeyStatus::from_key(cfg.quake_key.as_deref()),
            yingtu_key: ProviderKeyStatus::from_key(cfg.yingtu_key.as_deref()),
            shodan_key: ProviderKeyStatus::from_key(cfg.shodan_key.as_deref()),
            fengniao_key: ProviderKeyStatus::from_key(cfg.fengniao_key.as_deref()),
            log_retention_days: cfg.log_retention_days,
            project_env_enabled: cfg.project_env_enabled,
            project_env_image: cfg.project_env_image.clone(),
            project_env_idle_minutes: cfg.project_env_idle_minutes,
        }
    }
}

/// Default user settings file path (`<OXSY_HOME>/settings.json`).
pub fn default_settings_path() -> PathBuf {
    crate::config::oxsy_home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("settings.json")
}

/// Router with the default user settings path plus the provider connection-test route.
pub fn router() -> Router<Arc<WebState>> {
    router_with_path(default_settings_path())
}

/// Routes with an explicit settings file path (used by tests to isolate from the real home dir).
pub fn router_with_path(settings_path: PathBuf) -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/config", axum::routing::get(get_config).put(put_config))
        .route(
            "/api/config/providers/{provider}/test",
            axum::routing::post(test_provider_connection),
        )
        .layer(Extension(settings_path))
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// Validate and normalize a `model_limits` map: `{ "<model id>": { "context_window": N,
/// "max_output_tokens"?: N | null } }`. Keys are trimmed (blank keys rejected),
/// `context_window` must be an integer >= 1000, and `max_output_tokens` 0/null/absent is
/// normalized to omitted (`None`).
fn validate_model_limits(value: &Value) -> Result<Value, String> {
    let entries = value
        .as_object()
        .ok_or_else(|| "model_limits must be an object mapping model ids to limits".to_string())?;
    let mut out = Map::new();
    for (raw_id, raw_limits) in entries {
        let id = raw_id.trim();
        if id.is_empty() {
            return Err("model_limits keys must be non-empty model ids".to_string());
        }
        let limits = raw_limits.as_object().ok_or_else(|| {
            format!("model_limits[{id:?}] must be an object with context_window")
        })?;
        let context_window = limits
            .get("context_window")
            .and_then(Value::as_u64)
            .filter(|v| (1000..=usize::MAX as u64).contains(v))
            .ok_or_else(|| {
                format!("model_limits[{id:?}].context_window must be an integer >= 1000")
            })?;
        let max_output_tokens = match limits.get("max_output_tokens") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64() {
                Some(0) => None,
                Some(n) if n <= usize::MAX as u64 => Some(n),
                _ => {
                    return Err(format!(
                        "model_limits[{id:?}].max_output_tokens must be an integer >= 1 or null"
                    ));
                }
            },
        };
        let mut normalized = Map::new();
        normalized.insert("context_window".to_string(), json!(context_window));
        if let Some(max_output_tokens) = max_output_tokens {
            normalized.insert("max_output_tokens".to_string(), json!(max_output_tokens));
        }
        out.insert(id.to_string(), Value::Object(normalized));
    }
    Ok(Value::Object(out))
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
        "provider" => {
            let raw = value
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "provider must be one of openai, anthropic".to_string())?;
            match raw.to_ascii_lowercase().as_str() {
                "openai" => Ok(json!("openai")),
                "anthropic" => Ok(json!("anthropic")),
                _ => Err("provider must be one of openai, anthropic".to_string()),
            }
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
        "subagent_max_turns" => {
            let max = u64::from(crate::config::MAX_SUBAGENT_MAX_TURNS);
            match value.as_u64().filter(|v| *v >= 1 && *v <= max) {
                Some(v) => Ok(json!(v)),
                None => Err(format!(
                    "subagent_max_turns must be an integer between 1 and {max}"
                )),
            }
        }
        "max_tokens" => match value.as_i64().filter(|v| *v >= 256) {
            Some(v) => Ok(json!(v)),
            None => Err("max_tokens must be an integer >= 256".to_string()),
        },
        "max_result_size_chars" => match value
            .as_u64()
            .filter(|v| *v >= MIN_MAX_RESULT_SIZE_CHARS as u64 && *v <= usize::MAX as u64)
        {
            Some(v) => Ok(json!(v)),
            None => Err(format!(
                "max_result_size_chars must be an integer >= {MIN_MAX_RESULT_SIZE_CHARS}"
            )),
        },
        "hooks" => {
            let parsed: HookSettings = serde_json::from_value(value.clone())
                .map_err(|e| format!("hooks must be a valid hook settings object: {e}"))?;
            Ok(json!(parsed))
        }
        "permissions" => {
            let parsed: PermissionSettings = serde_json::from_value(value.clone())
                .map_err(|e| format!("permissions must be a valid permissions object: {e}"))?;
            Ok(json!(parsed))
        }
        "risk_gate" => {
            let mut parsed: RiskGateSettings = serde_json::from_value(value.clone())
                .map_err(|e| format!("risk_gate must be a valid risk gate object: {e}"))?;
            parsed.normalize();
            if parsed.exempt_paths.iter().any(|path| !path.starts_with('/')) {
                return Err("免确认路径必须是绝对路径".to_string());
            }
            Ok(json!(parsed))
        }
        "model_limits" => validate_model_limits(value),
        "asset_rate_per_sec" => match value
            .as_u64()
            .filter(|v| *v >= 1 && *v <= u64::from(u32::MAX))
        {
            Some(v) => Ok(json!(v)),
            None => Err("asset_rate_per_sec must be a positive integer".to_string()),
        },
        "log_retention_days" => match value
            .as_u64()
            .filter(|v| *v >= 1 && *v <= u64::from(u32::MAX))
        {
            Some(v) => Ok(json!(v)),
            None => Err("log_retention_days must be a positive integer".to_string()),
        },
        "project_env_image" => {
            let image = value
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter(|s| !s.chars().any(|c| c.is_whitespace() || c.is_control()))
                .ok_or_else(|| {
                    "project_env_image must be a non-empty image name without whitespace".to_string()
                })?;
            Ok(json!(image))
        }
        "project_env_idle_minutes" => value
            .as_u64()
            .map(|v| json!(v))
            .ok_or_else(|| "project_env_idle_minutes must be a non-negative integer".to_string()),
        "fofa_key" | "quake_key" | "yingtu_key" | "shodan_key" | "fengniao_key" => {
            match value.as_str() {
                Some(raw) => {
                    if raw.chars().any(char::is_control) {
                        Err(format!("{key} must not contain control characters"))
                    } else {
                        // Empty / whitespace-only clears the saved key; errors never echo the value.
                        Ok(json!(raw.trim()))
                    }
                }
                None => Err(format!(
                    "{key} must be a string (pass an empty string to clear the key)"
                )),
            }
        }
        "auto_compact"
        | "microcompact"
        | "memory_auto_extract"
        | "memory_auto_consolidate"
        | "browser_headless"
        | "browser_block_private"
        | "auto_add_dictionary"
        | "project_env_enabled" => value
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
            "provider" => {
                if let Some(norm) = value.as_str().and_then(|raw| {
                    let norm = raw.trim().to_ascii_lowercase();
                    (norm == "openai" || norm == "anthropic").then_some(norm)
                }) {
                    base.provider = Some(norm);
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
            "subagent_max_turns" => {
                if let Some(n) = value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| (1..=crate::config::MAX_SUBAGENT_MAX_TURNS).contains(n))
                {
                    base.subagent_max_turns = n;
                }
            }
            "max_tokens" => {
                if let Some(n) = value.as_i64() {
                    base.max_tokens = n;
                }
            }
            "max_result_size_chars" => {
                if let Some(n) = value.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    base.max_result_size_chars = n;
                }
            }
            "hooks" => {
                if let Ok(hooks) = serde_json::from_value::<HookSettings>(value.clone()) {
                    for hook in hooks.pre_tool_use {
                        if !base.hooks.pre_tool_use.contains(&hook) {
                            base.hooks.pre_tool_use.push(hook);
                        }
                    }
                    for hook in hooks.post_tool_use {
                        if !base.hooks.post_tool_use.contains(&hook) {
                            base.hooks.post_tool_use.push(hook);
                        }
                    }
                    for hook in hooks.post_tool_use_failure {
                        if !base.hooks.post_tool_use_failure.contains(&hook) {
                            base.hooks.post_tool_use_failure.push(hook);
                        }
                    }
                }
            }
            "permissions" => {
                if let Ok(permissions) = serde_json::from_value::<PermissionSettings>(value.clone()) {
                    for rule in permissions.allow {
                        if !base.permissions.allow.contains(&rule) {
                            base.permissions.allow.push(rule);
                        }
                    }
                    for rule in permissions.ask {
                        if !base.permissions.ask.contains(&rule) {
                            base.permissions.ask.push(rule);
                        }
                    }
                    for rule in permissions.deny {
                        if !base.permissions.deny.contains(&rule) {
                            base.permissions.deny.push(rule);
                        }
                    }
                }
            }
            "risk_gate" => {
                if let Ok(mut risk_gate) = serde_json::from_value::<RiskGateSettings>(value.clone()) {
                    risk_gate.normalize();
                    base.risk_gate = risk_gate;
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
            "model_limits" => {
                // Replace rather than merge: an applied `model_limits` map is the complete
                // override set (a PUT patch carries the full map from ConfigJson), so an id
                // omitted from the map loses its override. `Config::resolve` still merges
                // layers per model id across settings files.
                if let Ok(layer) = serde_json::from_value::<HashMap<String, ModelLimits>>(value.clone())
                {
                    let mut replaced = HashMap::new();
                    crate::config::merge_model_limits(&mut replaced, &layer);
                    base.model_limits = replaced;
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
            "asset_rate_per_sec" => {
                if let Some(n) = value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                {
                    base.asset_rate_per_sec = n;
                }
            }
            "auto_add_dictionary" => {
                if let Some(b) = value.as_bool() {
                    base.auto_add_dictionary = b;
                }
            }
            "fofa_key" => apply_key_setting(&mut base.fofa_key, value),
            "quake_key" => apply_key_setting(&mut base.quake_key, value),
            "yingtu_key" => apply_key_setting(&mut base.yingtu_key, value),
            "shodan_key" => apply_key_setting(&mut base.shodan_key, value),
            "fengniao_key" => apply_key_setting(&mut base.fengniao_key, value),
            "log_retention_days" => {
                if let Some(n) = value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                {
                    base.log_retention_days = n;
                }
            }
            "project_env_enabled" => {
                if let Some(b) = value.as_bool() {
                    base.project_env_enabled = b;
                }
            }
            "project_env_image" => {
                if let Some(image) = value
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control()))
                {
                    base.project_env_image = image.to_string();
                }
            }
            "project_env_idle_minutes" => {
                if let Some(n) = value.as_u64() {
                    base.project_env_idle_minutes = n;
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

/// File name shown in user-facing errors (never the full server path).
fn settings_file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("settings.json")
        .to_string()
}

/// Render a [`ConfigError`] without leaking absolute filesystem paths: file-related errors keep
/// only the file name.
fn sanitize_config_error(err: &crate::config::ConfigError) -> String {
    match err {
        crate::config::ConfigError::Io { path, source } => {
            format!("cannot read settings file `{}`: {source}", settings_file_name(path))
        }
        crate::config::ConfigError::Parse { path, message } => {
            format!("invalid settings file `{}`: {message}", settings_file_name(path))
        }
        other => other.to_string(),
    }
}

fn read_settings_object(settings_path: &Path) -> Result<Option<Map<String, Value>>, String> {
    let file_name = settings_file_name(settings_path);
    let text = match std::fs::read_to_string(settings_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read settings file `{file_name}`: {e}")),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("invalid settings JSON in `{file_name}`: {e}"))?;
    match value {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(format!(
            "settings file `{file_name}` root must be a JSON object"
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
    let _guard = SETTINGS_IO_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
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
    let file_name = settings_file_name(settings_path);
    if let Some(parent) = settings_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!(
                "cannot create settings directory for `{file_name}`: {e}"
            ))?;
        }
    }
    atomic_write(settings_path, &bytes)
        .map_err(|e| format!("cannot write settings file `{file_name}`: {e}"))
}

/// Parse one environment variable as a boolean (`true/false/1/0/yes/no/on/off`).
fn env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Collect whitelisted settings overrides supplied through environment variables, using the
/// same names and precedence rules as [`Config::resolve`].
pub(crate) fn env_settings_map<F>(env: F) -> Map<String, Value>
where
    F: Fn(&str) -> Option<String>,
{
    fn get<F: Fn(&str) -> Option<String>>(env: &F, name: &str) -> Option<String> {
        env(name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }
    let mut map = Map::new();
    if let Some(v) = get(&env, "OXSY_MODEL") {
        map.insert("model".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_PROVIDER") {
        let norm = v.trim().to_ascii_lowercase();
        if norm == "openai" || norm == "anthropic" {
            map.insert("provider".into(), json!(norm));
        }
    }
    if let Some(raw) = get(&env, "OXSY_PERMISSION_MODE") {
        if let Ok(mode) = raw.parse::<PermissionMode>() {
            map.insert("permission_mode".into(), json!(mode.as_str()));
        }
    }
    if let Some(raw) = get(&env, "OXSY_REASONING_EFFORT") {
        if let Some(level) = normalize_reasoning_effort(&raw) {
            map.insert("reasoning_effort".into(), json!(level));
        }
    }
    if let Some(v) = get(&env, "OXSY_MAX_TURNS").and_then(|r| r.parse::<u32>().ok()) {
        map.insert("max_turns".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_SUBAGENT_MAX_TURNS")
        .and_then(|r| r.parse::<u32>().ok())
        .filter(|v| (1..=crate::config::MAX_SUBAGENT_MAX_TURNS).contains(v))
    {
        map.insert("subagent_max_turns".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_MAX_TOKENS").and_then(|r| r.parse::<i64>().ok()) {
        map.insert("max_tokens".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_MAX_RESULT_CHARS").and_then(|r| r.parse::<usize>().ok()) {
        map.insert("max_result_size_chars".into(), json!(v));
    }
    for (env_name, key) in [
        ("OXSY_AUTO_COMPACT", "auto_compact"),
        ("OXSY_MICROCOMPACT", "microcompact"),
        ("OXSY_MEMORY_AUTO_EXTRACT", "memory_auto_extract"),
        ("OXSY_MEMORY_AUTO_CONSOLIDATE", "memory_auto_consolidate"),
        ("OXSY_BROWSER_HEADLESS", "browser_headless"),
        ("OXSY_BROWSER_BLOCK_PRIVATE", "browser_block_private"),
    ] {
        if let Some(v) = get(&env, env_name).and_then(|raw| env_bool(&raw)) {
            map.insert(key.into(), json!(v));
        }
    }
    if let Some(v) = get(&env, "OXSY_AUTO_COMPACT_THRESHOLD")
        .and_then(|r| r.parse::<usize>().ok())
    {
        map.insert("auto_compact_threshold_tokens".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_BASH_TIMEOUT_MS").and_then(|r| r.parse::<u64>().ok()) {
        map.insert("bash_timeout_ms".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_BROWSER_IDLE_TIMEOUT_MS")
        .and_then(|r| r.parse::<u64>().ok())
    {
        map.insert("browser_idle_timeout_ms".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_LLM_MAX_RETRIES").and_then(|r| r.parse::<usize>().ok()) {
        map.insert("llm_max_retries".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_LLM_RETRY_BASE_MS").and_then(|r| r.parse::<u64>().ok()) {
        map.insert("llm_retry_base_ms".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_LLM_RETRY_MAX_MS").and_then(|r| r.parse::<u64>().ok()) {
        map.insert("llm_retry_max_ms".into(), json!(v));
    }
    if let Some(raw) = get(&env, crate::config::llm_fallback_models_env_name()) {
        let models: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .collect();
        map.insert(EXTRA_MODELS_KEY.into(), json!(models));
    }
    // Mapping-platform key environment overrides (same names/precedence as Config::resolve).
    for (key, names) in [
        ("fofa_key", &["OXSY_FOFA_KEY", "FOFA_KEY"][..]),
        ("quake_key", &["OXSY_QUAKE_KEY", "QUAKE_KEY"][..]),
        ("yingtu_key", &["OXSY_YINGTU_KEY", "YINGTU_KEY"][..]),
        (
            "shodan_key",
            &["OXSY_SHODAN_KEY", "SHODAN_KEY", "SHODAN_API_KEY"][..],
        ),
    ] {
        if let Some(value) = names.iter().find_map(|name| get(&env, name)) {
            map.insert(key.into(), json!(value));
        }
    }
    if let Some(v) = get(&env, "OXSY_LOG_RETENTION_DAYS")
        .and_then(|raw| raw.parse::<u32>().ok())
        .filter(|v| *v >= 1)
    {
        map.insert("log_retention_days".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_PROJECT_ENV_ENABLED").and_then(|raw| env_bool(&raw)) {
        map.insert("project_env_enabled".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_PROJECT_ENV_IMAGE") {
        map.insert("project_env_image".into(), json!(v));
    }
    if let Some(v) = get(&env, "OXSY_PROJECT_ENV_IDLE_MINUTES")
        .and_then(|raw| raw.parse::<u64>().ok())
    {
        map.insert("project_env_idle_minutes".into(), json!(v));
    }
    if ["OXSY_RISK_GATE", "OXSY_RISK_GATE_LEVEL", "OXSY_RISK_GATE_EXEMPT_PATHS"]
        .iter()
        .any(|name| get(&env, name).is_some())
    {
        let mut gate = RiskGateSettings::default();
        if gate.apply_env(|name| get(&env, name)).is_ok() {
            map.insert("risk_gate".into(), json!(gate));
        }
    }
    map
}

/// Apply a key setting from a settings map: empty/whitespace clears, otherwise replaces.
fn apply_key_setting(target: &mut Option<String>, value: &Value) {
    if let Some(raw) = value.as_str() {
        let trimmed = raw.trim();
        *target = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
}

/// Effective runtime config = startup base + user settings + project settings + environment,
/// matching [`Config::resolve`] precedence (env > project > user > base/startup).
///
/// Strict: each settings layer must deserialize into [`FileSettings`], [`Config::resolve`]
/// validates layer/env values (including cross-field retry checks), and the merged result is
/// checked with [`Config::validate_effective`] (so a hand-edited `max_turns: 0` on disk is
/// rejected instead of being reported/injected).
pub fn effective_config(base: &Config, settings_path: &Path) -> Result<Config, String> {
    effective_config_with_env(base, settings_path, |name| std::env::var(name).ok())
}

/// Pure/testable variant of [`effective_config`] with an injected environment lookup.
pub(crate) fn effective_config_with_env<F>(
    base: &Config,
    settings_path: &Path,
    env: F,
) -> Result<Config, String>
where
    F: Fn(&str) -> Option<String>,
{
    let user_map = read_settings_object(settings_path)?;
    let project_path = base.cwd.join(".0xsy").join("settings.json");
    let project_map = if project_path != settings_path {
        read_settings_object(&project_path)?
    } else {
        None
    };
    effective_config_from_maps(base, user_map.as_ref(), project_map.as_ref(), env)
}

fn parse_file_settings_layer(
    label: &str,
    map: &Map<String, Value>,
) -> Result<FileSettings, String> {
    serde_json::from_value::<FileSettings>(Value::Object(map.clone()))
        .map_err(|e| format!("invalid {label} settings: {e}"))
}

/// Compute and strictly validate the effective configuration from pre-read settings objects.
pub(crate) fn effective_config_from_maps<F>(
    base: &Config,
    user_map: Option<&Map<String, Value>>,
    project_map: Option<&Map<String, Value>>,
    env: F,
) -> Result<Config, String>
where
    F: Fn(&str) -> Option<String>,
{
    let user_fs = match user_map {
        Some(map) => Some(parse_file_settings_layer("user", map)?),
        None => None,
    };
    let project_fs = match project_map {
        Some(map) => Some(parse_file_settings_layer("project", map)?),
        None => None,
    };
    // Reuse the strict layered merge/validation (`Config::resolve`) for every settings layer
    // and the environment, then overlay only the effective (whitelisted + hooks/permissions)
    // values onto the startup base so untouched base fields (session_dir, browser_python, ...) survive.
    let resolved = Config::resolve(&base.cwd, user_fs.as_ref(), project_fs.as_ref(), |name| env(name))
        .map_err(|err| format!(
            "invalid effective configuration: {}",
            sanitize_config_error(&err)
        ))?;
    let mut cfg = base.clone();
    // `model_limits` layers merge per model id across settings files (project over user)
    // into a fresh map, matching `Config::resolve` (which starts from `model_limits: {}`).
    // Never seed from `base.model_limits`: `base` is usually the previous runtime snapshot,
    // so seeding from it kept overrides whose ids were removed from settings (BUG-01).
    // `Config.model_limits` stays override-only; catalog metadata is layered underneath at
    // runtime by `WebState::effective_model_limits_for`.
    let mut merged_model_limits: HashMap<String, ModelLimits> = HashMap::new();
    let mut model_limit_layers: Vec<&Value> = Vec::new();
    for map in [user_map, project_map].into_iter().flatten() {
        if let Some(limits) = map.get("model_limits") {
            model_limit_layers.push(limits);
            let mut without_limits = map.clone();
            without_limits.remove("model_limits");
            apply_settings_map_to_config(&mut cfg, &without_limits);
        } else {
            apply_settings_map_to_config(&mut cfg, map);
        }
    }
    let env_map = env_settings_map(|name| env(name));
    apply_settings_map_to_config(&mut cfg, &env_map);
    for limits_value in model_limit_layers {
        if let Ok(layer) = serde_json::from_value::<HashMap<String, ModelLimits>>(limits_value.clone()) {
            crate::config::merge_model_limits(&mut merged_model_limits, &layer);
        }
    }
    cfg.model_limits = merged_model_limits;
    // Provider keys / retention come from the freshly resolved layers + env, never from a
    // stale startup base snapshot (removing a key from settings clears it immediately).
    cfg.fofa_key = resolved.fofa_key;
    cfg.quake_key = resolved.quake_key;
    cfg.yingtu_key = resolved.yingtu_key;
    cfg.shodan_key = resolved.shodan_key;
    cfg.fengniao_key = resolved.fengniao_key;
    cfg.log_retention_days = resolved.log_retention_days;
    // Always take the fully resolved gate (layers + environment; removing the block restores
    // defaults immediately instead of leaving the previous runtime snapshot in place).
    cfg.risk_gate = resolved.risk_gate;
    cfg.cwd = base.cwd.clone();
    cfg.validate_effective()
        .map_err(|err| format!(
            "invalid effective configuration: {}",
            sanitize_config_error(&err)
        ))?;
    Ok(cfg)
}

/// Fields whose effects cannot be applied to already-running resources: `browser_headless`
/// only applies to browser instances started after the change (existing instances keep their
/// mode). All other settings apply without a restart (model settings on the next request,
/// browser idle timeout on the next sweeper tick, URL/SSRF policy on every request and pushed
/// to running browser instances).
const RESTART_REQUIRED_KEYS: [&str; 1] = ["browser_headless"];

/// Whether the effective value of a restart-required key actually changed between `old` and
/// `new` (project/env overrides or a no-op patch leave the effective config unchanged).
fn restart_required_key_changed(key: &str, old: &Config, new: &Config) -> bool {
    match key {
        "browser_headless" => old.browser_headless != new.browser_headless,
        _ => false,
    }
}

/// Whether `model` is acceptable for `PUT /api/config`: an empty (offline) catalog accepts any
/// model; otherwise the model must be in the catalog (tolerating the `openai/` routing prefix
/// and catalog entries that carry it) or match the current configured / fallback models.
fn strip_openai_prefix(value: &str) -> &str {
    let trimmed = value.trim();
    trimmed.strip_prefix("openai/").unwrap_or(trimmed)
}

fn model_allowed(catalog: &[ModelCatalogEntry], cfg: &Config, model: &str) -> bool {
    if catalog.is_empty() {
        return true;
    }
    let model = model.trim();
    if model.is_empty() {
        return false;
    }
    let key = strip_openai_prefix(model);
    if model == cfg.model || key == strip_openai_prefix(&cfg.model) {
        return true;
    }
    if cfg
        .llm_fallback_models
        .iter()
        .any(|candidate| {
            candidate.trim() == model || strip_openai_prefix(candidate) == key
        })
    {
        return true;
    }
    catalog.iter().any(|entry| {
        entry.id == model
            || entry.id == key
            || strip_openai_prefix(&entry.id) == key
            || strip_openai_prefix(&entry.id) == model
    })
}

/// Try to build a provider for `cfg.model` before persisting a hot-reloaded model/provider.
/// Reuses the startup provider when neither model nor provider changed.
fn probe_llm_for_config(state: &WebState, cfg: &Config) -> Result<(), String> {
    if cfg.model == state.startup_config.model
        && cfg.provider == state.startup_config.provider
    {
        return Ok(());
    }
    if let Some(factory) = &state.llm_factory {
        return factory(&cfg.model)
            .map(|_| ())
            .map_err(|err| format!("cannot build provider for model `{}`: {err}", cfg.model));
    }
    crate::providers::routed_provider_for_model(cfg, &cfg.model)
        .map(|_| ())
        .map_err(|err| format!("cannot build provider for model `{}`: {err}", cfg.model))
}

async fn get_config(
    State(state): State<Arc<WebState>>,
    Extension(settings_path): Extension<PathBuf>,
) -> Response {
    let base = state.config_snapshot();
    match effective_config(&base, &settings_path) {
        Ok(cfg) => (StatusCode::OK, Json(config_json_value(&cfg))).into_response(),
        Err(msg) => json_error(StatusCode::UNPROCESSABLE_ENTITY, msg),
    }
}

/// Serialize the public config view. Only `{configured, hint}` is ever exposed for API keys;
/// when no `fengniao_key` is saved, its status reflects the `FN_API_KEY` environment fallback.
fn config_json_value(cfg: &Config) -> Value {
    let mut out = serde_json::to_value(ConfigJson::from_config(cfg)).unwrap_or_else(|_| json!({}));
    let saved_fengniao = cfg
        .fengniao_key
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if !saved_fengniao
        && let Some(env_key) = crate::assets::company::api_key_from_env()
        && let Some(map) = out.as_object_mut()
        && let Ok(status) = serde_json::to_value(ProviderKeyStatus::from_key(Some(env_key.as_str())))
    {
        map.insert("fengniao_key".to_string(), status);
    }
    out
}

/// Apply a runtime config change to idle slot contexts immediately. Busy slots (context held
/// by the supervisor) are synchronized at the start of their next run. Returns
/// `(applied, errors)`: `applied` is true when at least one slot whose persisted
/// `config_seen` was stale successfully synchronized (this includes retrying a previously
/// failed hot reload), and `errors` holds one message per slot whose hot reload failed (e.g.
/// the new model's provider could not be built; that slot keeps its previous
/// model/provider pair and remains stale for the next attempt).
async fn apply_runtime_config_to_slots(state: &Arc<WebState>) -> (bool, Vec<String>) {
    let slots: Vec<Arc<super::SessionSlot>> = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    };
    let current = state.config_snapshot();
    let mut applied = false;
    let mut errors = Vec::new();
    for slot in slots {
        if slot.is_deleted() {
            continue;
        }
        let stale = slot
            .config_seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            != Some(&current);
        let mut guard = slot.ctx.lock().await;
        if let Some(ctx) = guard.as_mut() {
            if slot.is_deleted() {
                continue;
            }
            match super::runner::sync_ctx_with_runtime_config_checked(state, &slot, ctx) {
                Ok(()) => {
                    if stale {
                        applied = true;
                    }
                }
                Err(err) => errors.push(err),
            }
        }
    }
    (applied, errors)
}

/// Revert runtime configuration after a failed PUT (hot reload or disk write failure): restore
/// the previous state snapshot and push every idle slot context back to it (including slots
/// whose failed sync left `config_seen` at the previous config while partially applying
/// unrelated fields from the rejected candidate).
async fn rollback_runtime_config(state: &Arc<WebState>, candidate: &Config, before: &Config) {
    let slots: Vec<Arc<super::SessionSlot>> = {
        state
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    };
    state.set_config(before.clone());
    crate::permissions::set_default_risk_gate(before.risk_gate.clone());
    for slot in &slots {
        if slot.is_deleted() {
            continue;
        }
        let seen = slot
            .config_seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if seen.as_ref() != Some(before) {
            continue;
        }
        let mut guard = slot.ctx.lock().await;
        if let Some(ctx) = guard.as_mut()
            && !slot.is_deleted()
        {
            let _ = super::runner::apply_config_diff_to_ctx(state, ctx, candidate, before);
        }
    }
    // Slots that had already recorded the candidate `config_seen` are reverted by the normal
    // diff sync against the restored snapshot.
    let _ = apply_runtime_config_to_slots(state).await;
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
    let _put_guard = PUT_CONFIG_LOCK.lock().await;
    let before = state.config_snapshot();
    // Effective configuration before this patch (project/env layers may override user settings).
    let before_effective = effective_config(&before, &settings_path);

    // Build the candidate settings object in memory (without touching the file) and strictly
    // validate the merged effective configuration before any state/disk mutation.
    let mut candidate_map = match read_settings_object(&settings_path) {
        Ok(map) => map.unwrap_or_default(),
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    for (key, value) in &clean {
        candidate_map.insert(key.clone(), value.clone());
    }
    let project_path = before.cwd.join(".0xsy").join("settings.json");
    let project_map = if project_path != settings_path {
        match read_settings_object(&project_path) {
            Ok(map) => map,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        None
    };
    let candidate = match effective_config_from_maps(
        &before,
        Some(&candidate_map),
        project_map.as_ref(),
        |name| std::env::var(name).ok(),
    ) {
        Ok(cfg) => cfg,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let before_effective_cfg = before_effective.as_ref().ok().cloned();
    // A PUT `model_limits` patch carries the full override map from ConfigJson, so it
    // replaces the settings-level override set instead of merging into it (omitting an id
    // removes its override). `candidate.model_limits` stays override-only; catalog metadata
    // is layered underneath at runtime by `WebState::effective_model_limits_for`.
    if let Some(model) = clean.get("model").and_then(Value::as_str) {
        let allowed_cfg = before_effective_cfg.as_ref().unwrap_or(&before);
        if !model_allowed(&state.models, allowed_cfg, model) {
            return json_error(StatusCode::BAD_REQUEST, format!("unknown model `{model}`"));
        }
    }
    // Trial-build the provider for a new model/provider before writing anything: a bad model
    // (for example `openai/...` without a key) must fail the request, never be persisted.
    if let Err(msg) = probe_llm_for_config(&state, &candidate) {
        return json_error(StatusCode::BAD_REQUEST, msg);
    }

    let changed = before_effective_cfg
        .as_ref()
        .is_none_or(|old| *old != candidate);
    if changed {
        state.set_config(candidate.clone());
    }
    // New sessions and sub-agents read the process-wide default when building their
    // PermissionChecker; update it together with the runtime snapshot so saving takes effect
    // immediately even for contexts that do not exist yet.
    crate::permissions::set_default_risk_gate(candidate.risk_gate.clone());
    // Apply to idle slots; a runtime hot-reload failure rolls the runtime state back and
    // returns 422 without writing the invalid config to disk.
    let (runtime_applied, runtime_errors) = apply_runtime_config_to_slots(&state).await;
    if !runtime_errors.is_empty() {
        if changed {
            rollback_runtime_config(&state, &candidate, &before).await;
        }
        return json_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("runtime hot reload failed: {}", runtime_errors.join("; ")),
        );
    }
    if !clean.is_empty() {
        if let Err(msg) = write_user_settings(&settings_path, &clean) {
            if changed {
                rollback_runtime_config(&state, &candidate, &before).await;
            }
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
    }
    let cfg = candidate;
    let runtime_updated = (changed || runtime_applied) && runtime_errors.is_empty();
    let mut out = config_json_value(&cfg);
    if let Some(m) = out.as_object_mut() {
        m.insert("saved".to_string(), Value::Bool(true));
        m.insert("runtime_updated".to_string(), Value::Bool(runtime_updated));
        // Only report keys whose effective value actually changed (project/env layer or a
        // no-op patch may leave the effective config unchanged).
        let restart_required: Vec<&str> = clean
            .keys()
            .map(String::as_str)
            .filter(|key| {
                RESTART_REQUIRED_KEYS.contains(key)
                    && before_effective_cfg
                        .as_ref()
                        .is_none_or(|old| restart_required_key_changed(key, old, &cfg))
            })
            .collect();
        if !restart_required.is_empty() {
            m.insert("restart_required".to_string(), json!(restart_required));
        }
    }
    (StatusCode::OK, Json(out)).into_response()
}

// ---------------------------------------------------------------------------
// Provider connection test (`POST /api/config/providers/{provider}/test`)
// ---------------------------------------------------------------------------

/// Providers accepted by the connection-test route.
pub const PROVIDER_TEST_KEYS: [&str; 5] = ["fofa", "quake", "yingtu", "shodan", "fengniao"];

#[cfg(test)]
mod provider_test_override {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static BASES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

    fn map() -> &'static Mutex<HashMap<String, String>> {
        BASES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(super) fn get(provider: &str) -> Option<String> {
        map()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(provider)
            .cloned()
    }

    /// 测试用：临时把某个平台的接口基地址指向本地模拟服务（Drop 时恢复）。
    pub(super) struct BaseGuard {
        provider: String,
    }

    impl BaseGuard {
        pub(super) fn set(provider: &str, base: &str) -> Self {
            map()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(provider.to_string(), base.to_string());
            Self { provider: provider.to_string() }
        }
    }

    impl Drop for BaseGuard {
        fn drop(&mut self) {
            map()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&self.provider);
        }
    }
}

/// Production builds always use the fixed official platform endpoints; only unit tests install
/// a local mock override (never configurable through settings or environment).
#[cfg(test)]
fn test_provider_base_override(provider: &str) -> Option<String> {
    provider_test_override::get(provider)
}

#[cfg(not(test))]
fn test_provider_base_override(_provider: &str) -> Option<String> {
    None
}

/// Remove the request key (raw and URL-encoded) plus any credential-looking fragments from an
/// error message before returning it to the client or logging.
fn scrub_provider_error(error: &str, key: &str) -> String {
    let mut text = error.to_string();
    if !key.is_empty() {
        text = text.replace(key, "***");
        let encoded: String = url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
        if encoded != key {
            text = text.replace(&encoded, "***");
        }
    }
    let text = crate::logs::redact_text(&text);
    if text.chars().count() > 1000 {
        let mut out: String = text.chars().take(1000).collect();
        out.push('…');
        out
    } else {
        text
    }
}

fn configured_key_for_test(cfg: &Config, provider: &str) -> Option<String> {
    let raw = match provider {
        "fofa" => cfg.fofa_key.as_deref(),
        "quake" => cfg.quake_key.as_deref(),
        "yingtu" => cfg.yingtu_key.as_deref(),
        "shodan" => cfg.shodan_key.as_deref(),
        "fengniao" => {
            let saved = cfg
                .fengniao_key
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            return saved
                .map(str::to_string)
                .or_else(crate::assets::company::api_key_from_env);
        }
        _ => None,
    };
    raw.map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// `POST /api/config/providers/{provider}/test` — send one minimal request with the currently
/// saved key and return `{ok, latency_ms, error}`. The key itself is never returned or logged.
async fn test_provider_connection(
    State(state): State<Arc<WebState>>,
    Extension(settings_path): Extension<PathBuf>,
    axum::extract::Path(provider): axum::extract::Path<String>,
) -> Response {
    let provider = provider.trim().to_ascii_lowercase();
    if !PROVIDER_TEST_KEYS.contains(&provider.as_str()) {
        return json_error(
            StatusCode::NOT_FOUND,
            format!(
                "unknown provider `{provider}` (expected one of: {})",
                PROVIDER_TEST_KEYS.join(", ")
            ),
        );
    }
    let cfg = match effective_config(&state.config_snapshot(), &settings_path) {
        Ok(cfg) => cfg,
        Err(msg) => return json_error(StatusCode::UNPROCESSABLE_ENTITY, msg),
    };
    let Some(key) = configured_key_for_test(&cfg, &provider) else {
        return Json(json!({
            "ok": false,
            "latency_ms": 0,
            "error": format!("未配置 {provider} 的 API Key，请先在设置中保存"),
        }))
        .into_response();
    };
    let policy = state.browser_pool.policy_config();
    let ctx = crate::assets::ce_sources::CeQueryContext::new(&policy, None);
    let started = std::time::Instant::now();
    let result: Result<(), String> = match provider.as_str() {
        "fofa" => {
            let source = match test_provider_base_override("fofa") {
                Some(base) => crate::assets::ce_sources::fofa::FofaSource::with_endpoints(
                    Some(key.clone()),
                    base.clone(),
                    base,
                ),
                None => crate::assets::ce_sources::fofa::FofaSource::new(Some(key.clone())),
            };
            source
                .check_connection(&ctx)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
        "quake" => {
            use crate::assets::ce_sources::CeSource as _;
            let source = match test_provider_base_override("quake") {
                Some(base) => crate::assets::ce_sources::quake::QuakeSource::with_endpoint(
                    Some(key.clone()),
                    format!(
                        "{}/api/v3/search/quake_service",
                        base.trim_end_matches('/')
                    ),
                ),
                None => crate::assets::ce_sources::quake::QuakeSource::new(Some(key.clone())),
            };
            source
                .query_domain("example.com", &ctx)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
        "yingtu" => {
            use crate::assets::ce_sources::CeSource as _;
            let source = match test_provider_base_override("yingtu") {
                Some(base) => crate::assets::ce_sources::yingtu::YingtuSource::with_base_url(
                    Some(key.clone()),
                    base,
                ),
                None => crate::assets::ce_sources::yingtu::YingtuSource::new(Some(key.clone())),
            };
            source
                .query_domain("example.com", &ctx)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
        "shodan" => {
            use crate::assets::ce_sources::CeSource as _;
            let source = match test_provider_base_override("shodan") {
                Some(base) => crate::assets::ce_sources::shodan::ShodanSource::with_base_url(
                    Some(key.clone()),
                    base,
                ),
                None => crate::assets::ce_sources::shodan::ShodanSource::new(Some(key.clone())),
            };
            source
                .query_domain("example.com", &ctx)
                .await
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
        "fengniao" => {
            let base = match test_provider_base_override("fengniao") {
                Some(base) => base,
                None => crate::assets::company::base_url_from_env(),
            };
            let client = crate::assets::company::CompanyClient::new(base, Some(key.clone()));
            client
                .search_hint(&ctx, "测试企业")
                .await
                .map(|_| ())
                .map_err(|err| err.to_string())
        }
        _ => unreachable!("provider validated above"),
    };
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match result {
        Ok(()) => Json(json!({ "ok": true, "latency_ms": latency_ms, "error": null })).into_response(),
        Err(err) => {
            let message = scrub_provider_error(&err, &key);
            Json(json!({ "ok": false, "latency_ms": latency_ms, "error": message })).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use crate::mcp::McpManager;
    use crate::providers::{LlmError, LlmFactory, LlmProvider};
    use crate::tools::risk::RiskGateLevel;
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
            sitemap_persist: false,
            api_key: Some("super-secret-key-must-not-leak".into()),
            base_url: Some("https://internal-gateway.example/v1".into()),
            openai_api_key: Some("sk-openai-test-key".into()),
            openai_base_url: Some("https://openai-gateway.example/v1".into()),
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        }
    }

    fn make_app_state(
        dir: &TempDir,
        settings_path: PathBuf,
    ) -> (axum::Router, Arc<WebState>) {
        let state = Arc::new(WebState::new(
            base_config(dir),
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let app = router_with_path(settings_path).with_state(Arc::clone(&state));
        (app, state)
    }

    fn make_app(dir: &TempDir, settings_path: PathBuf) -> axum::Router {
        make_app_state(dir, settings_path).0
    }

    struct RiskGateDefaultGuard(crate::permissions::test_support::DefaultRiskGateResetGuard);

    impl RiskGateDefaultGuard {
        fn new() -> Self {
            Self(crate::permissions::test_support::DefaultRiskGateResetGuard::new())
        }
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
        for key in CONFIG_JSON_FIELDS {
            assert!(v.get(*key).is_some(), "missing {key} in {v}");
        }
        assert_eq!(v.as_object().unwrap().len(), CONFIG_JSON_FIELDS.len());
        assert!(v.get("api_key").is_none());
        assert!(v.get("base_url").is_none());
        assert_eq!(v["permission_mode"], "bypassPermissions");
        assert_eq!(v["reasoning_effort"], "none");
        assert_eq!(v["provider"], "anthropic");
        assert!(v["llm_fallback_models"].is_array());
        assert_eq!(v["model_limits"], json!({}));
        assert_eq!(
            v["risk_gate"],
            json!({"enabled": true, "level": "high_and_medium", "exempt_paths": []})
        );
        assert_eq!(v["cwd"], dir.path().to_string_lossy().to_string());
        // Key fields expose only {configured, hint}, never plaintext.
        for key in ["fofa_key", "quake_key", "yingtu_key", "shodan_key", "fengniao_key"] {
            assert_eq!(v[key], json!({"configured": false, "hint": ""}), "{key}: {v}");
        }
        assert_eq!(v["log_retention_days"], 30);
        // A configured key yields a 4-char hint, never the full value.
        let mut with_key = cfg.clone();
        with_key.fengniao_key = Some("PLACEHOLDER_SAVED_FENGNIAO_KEY_9876".into());
        let v2 = serde_json::to_value(ConfigJson::from_config(&with_key)).unwrap();
        assert_eq!(v2["fengniao_key"], json!({"configured": true, "hint": "9876"}));
        assert!(!v2.to_string().contains("PLACEHOLDER_SAVED_FENGNIAO_KEY_9876"));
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
            "provider": "openai",
            "permission_mode": "plan",
            "reasoning_effort": "high",
            "max_turns": 9,
            "subagent_max_turns": 77,
            "max_tokens": 4096,
            "max_result_size_chars": 22_000,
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
            "risk_gate": {"enabled": false, "level": "high", "exempt_paths": ["/tmp/scratch/"]},
            "model_limits": {
                "vendor/model-a": {"context_window": 200000, "max_output_tokens": 8192},
                "vendor/model-b": {"context_window": 100000, "max_output_tokens": 0},
                "  vendor/model-c  ": {"context_window": 300000, "max_output_tokens": null, "ignored": true}
            },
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
        assert_eq!(fs.provider.as_deref(), Some("openai"));
        assert_eq!(fs.permission_mode, Some(PermissionMode::Plan));
        assert_eq!(fs.max_turns, Some(9));
        assert_eq!(fs.subagent_max_turns, Some(77));
        assert_eq!(fs.risk_gate.as_ref().map(|gate| gate.level), Some(RiskGateLevel::High));
        assert_eq!(
            fs.risk_gate.as_ref().map(|gate| gate.exempt_paths.clone()),
            Some(vec!["/tmp/scratch/".to_string()])
        );
        assert_eq!(fs.llm_retry_max_ms, Some(5_000));
        assert_eq!(
            fs.llm_fallback_models.unwrap(),
            vec!["backup-1".to_string(), "backup-2".to_string()]
        );
        assert_eq!(fs.max_result_size_chars, Some(22_000));
        let fs_limits = fs.model_limits.expect("model_limits persisted");
        assert_eq!(
            fs_limits.get("vendor/model-a"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) })
        );
        // max_output_tokens 0/null is normalized to omitted (None); keys are trimmed.
        assert_eq!(
            fs_limits.get("vendor/model-b"),
            Some(&ModelLimits { context_window: 100_000, max_output_tokens: None })
        );
        assert_eq!(
            fs_limits.get("vendor/model-c"),
            Some(&ModelLimits { context_window: 300_000, max_output_tokens: None })
        );
        assert!(raw["model_limits"]["vendor/model-b"].get("max_output_tokens").is_none());
        assert!(raw["model_limits"]["vendor/model-c"].get("max_output_tokens").is_none());
        assert!(raw["model_limits"]["vendor/model-c"].get("ignored").is_none());

        let base = base_config(&dir);
        let effective = effective_config(&base, &path).unwrap();
        assert_eq!(effective.model, "new-model");
        assert_eq!(effective.provider.as_deref(), Some("openai"));
        assert_eq!(effective.permission_mode, PermissionMode::Plan);
        assert_eq!(effective.reasoning_effort.as_deref(), Some("high"));
        assert_eq!(effective.max_turns, 9);
        assert_eq!(effective.subagent_max_turns, 77);
        assert_eq!(effective.max_result_size_chars, 22_000);
        assert!(!effective.memory_auto_extract);
        assert!(!effective.memory_auto_consolidate);
        assert_eq!(effective.browser_idle_timeout_ms, 0);
        assert_eq!(effective.llm_max_retries, 2);
        assert_eq!(effective.llm_fallback_models, vec!["backup-1", "backup-2"]);
        assert_eq!(effective.cwd, base.cwd);
        assert_eq!(effective.base_url.as_deref(), Some("https://internal-gateway.example/v1"));
        assert_eq!(
            effective.model_limits.get("vendor/model-a"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) })
        );
        assert_eq!(
            effective.model_limits.get("vendor/model-b"),
            Some(&ModelLimits { context_window: 100_000, max_output_tokens: None })
        );
        assert_eq!(
            effective.model_limits.get("vendor/model-c"),
            Some(&ModelLimits { context_window: 300_000, max_output_tokens: None })
        );

        // Pure in-memory patch merge works without touching disk.
        let mut pure = base.clone();
        apply_settings_map_to_config(&mut pure, &validate_patch(&patch).unwrap());
        assert_eq!(pure.model, "new-model");
        assert_eq!(pure.provider.as_deref(), Some("openai"));
        assert_eq!(pure.max_turns, 9);
        assert_eq!(pure.subagent_max_turns, 77);
        assert_eq!(pure.max_result_size_chars, 22_000);
        assert_eq!(pure.cwd, base.cwd);
        assert_eq!(pure.model_limits, effective.model_limits);
    }

    #[test]
    fn subagent_max_turns_env_and_patch_roundtrip() {
        let dir = TempDir::new("cfg-subagent-turns");
        let settings_path = dir.path().join("home").join("settings.json");
        let base = base_config(&dir);

        // Environment override is picked up by the effective config view.
        let env_cfg = effective_config_with_env(&base, &settings_path, |name| {
            (name == "OXSY_SUBAGENT_MAX_TURNS").then(|| "33".to_string())
        })
        .unwrap();
        assert_eq!(env_cfg.subagent_max_turns, 33);
        // Out-of-range env value is rejected by Config::resolve (strict validation).
        let bad_env = effective_config_with_env(&base, &settings_path, |name| {
            (name == "OXSY_SUBAGENT_MAX_TURNS").then(|| "501".to_string())
        });
        assert!(bad_env.is_err(), "out-of-range env value must be rejected");

        let patch: Map<String, Value> = serde_json::from_value(json!({"subagent_max_turns": 64})).unwrap();
        let clean = validate_patch(&patch).unwrap();
        write_user_settings(&settings_path, &clean).unwrap();
        let saved = effective_config_with_env(&base, &settings_path, |_| None).unwrap();
        assert_eq!(saved.subagent_max_turns, 64);
        let from_json = ConfigJson::from_config(&saved);
        assert_eq!(from_json.subagent_max_turns, 64);

        // 0, above-cap and non-integer values are rejected by validate_patch.
        for bad in [
            json!({"subagent_max_turns": 0}),
            json!({"subagent_max_turns": 501}),
            json!({"subagent_max_turns": -5}),
            json!({"subagent_max_turns": 2.5}),
            json!({"subagent_max_turns": "50"}),
        ] {
            assert!(validate_patch(bad.as_object().unwrap()).is_err(), "should reject {bad}");
        }
        // Boundary values accepted.
        for good in [json!({"subagent_max_turns": 1}), json!({"subagent_max_turns": 500})] {
            assert!(validate_patch(good.as_object().unwrap()).is_ok(), "should accept {good}");
        }
    }

    #[test]
    fn invalid_values_are_rejected() {
        let bad_cases = [
            json!({"permission_mode": "superuser"}),
            json!({"permission_mode": 123}),
            json!({"max_turns": 0}),
            json!({"max_turns": -2}),
            json!({"max_turns": 1.5}),
            json!({"subagent_max_turns": 0}),
            json!({"subagent_max_turns": 501}),
            json!({"subagent_max_turns": -1}),
            json!({"subagent_max_turns": 1.5}),
            json!({"subagent_max_turns": "50"}),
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
            json!({"provider": "gemini"}),
            json!({"provider": 1}),
            json!({"max_result_size_chars": 999}),
            json!({"hooks": "nope"}),
            json!({"permissions": {"allow": "not-a-list"}}),
            json!({"llm_fallback_models": "not-a-list"}),
            json!({"llm_fallback_models": [123]}),
            json!({"model_limits": "not-an-object"}),
            json!({"model_limits": [1, 2]}),
            json!({"model_limits": {"": {"context_window": 1000}}}),
            json!({"model_limits": {"   ": {"context_window": 1000}}}),
            json!({"model_limits": {"vendor/model": 5}}),
            json!({"model_limits": {"vendor/model": {}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 999}}}),
            json!({"model_limits": {"vendor/model": {"context_window": -1}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000.5}}}),
            json!({"model_limits": {"vendor/model": {"context_window": "1000"}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000, "max_output_tokens": -1}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000, "max_output_tokens": "8k"}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000, "max_output_tokens": 1.5}}}),
        ];
        for c in bad_cases {
            let obj = c.as_object().unwrap().clone();
            assert!(validate_patch(&obj).is_err(), "should reject {c}");
        }
        // Boundary valids.
        for good in [
            json!({"permission_mode": "bypassPermissions"}),
            json!({"permission_mode": "dontAsk"}),
            json!({"provider": "openai"}),
            json!({"provider": "ANTHROPIC"}),
            json!({"max_result_size_chars": 1000}),
            json!({"hooks": {"PreToolUse": [{"matcher": "bash", "command": "true"}]}}),
            json!({"permissions": {"deny": ["write(*)"]}}),
            json!({"max_turns": 1}),
            json!({"subagent_max_turns": 1}),
            json!({"subagent_max_turns": 500}),
            json!({"max_tokens": 256}),
            json!({"auto_compact_threshold_tokens": 1000}),
            json!({"bash_timeout_ms": 1000}),
            json!({"llm_max_retries": 0}),
            json!({"llm_max_retries": 20}),
            json!({"browser_idle_timeout_ms": 0}),
            json!({"model_limits": {}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000}}}),
            json!({"model_limits": {" vendor/model ": {"context_window": 1000, "max_output_tokens": null}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000, "max_output_tokens": 0}}}),
            json!({"model_limits": {"vendor/model": {"context_window": 1000, "max_output_tokens": 1}}}),
        ] {
            assert!(validate_patch(good.as_object().unwrap()).is_ok(), "should accept {good}");
        }

        // Normalization: keys trimmed, max_output_tokens 0/null/absent omitted.
        let normalized = validate_patch(
            json!({"model_limits": {
                " vendor/a ": {"context_window": 2000, "max_output_tokens": 0},
                "vendor/b": {"context_window": 3000, "max_output_tokens": null},
                "vendor/c": {"context_window": 4000, "max_output_tokens": 500}
            }})
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            normalized["model_limits"],
            json!({
                "vendor/a": {"context_window": 2000},
                "vendor/b": {"context_window": 3000},
                "vendor/c": {"context_window": 4000, "max_output_tokens": 500}
            })
        );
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
            "subagent_max_turns": 45,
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
        assert_eq!(pv["subagent_max_turns"], 45);
        assert_eq!(pv["cwd"], v["cwd"]);

        // Subsequent GET reflects saved values identically.
        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK);
        for key in ["model", "permission_mode", "max_turns", "subagent_max_turns", "llm_fallback_models", "cwd"] {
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
            json!({"subagent_max_turns": 0}),
            json!({"subagent_max_turns": 501}),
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

    #[test]
    fn effective_config_precedence_matches_resolve_env_project_user_base() {
        let dir = TempDir::new("cfg-priority");
        let user_path = dir.path().join("home").join("settings.json");
        std::fs::create_dir_all(user_path.parent().unwrap()).unwrap();
        std::fs::write(
            &user_path,
            json!({
                "model": "user-model",
                "max_turns": 9,
                "permission_mode": "acceptEdits",
                "auto_compact": false,
                "memory_auto_consolidate": false,
                "bash_timeout_ms": 5000
            })
            .to_string(),
        )
        .unwrap();
        let project_root = dir.path().join("proj");
        let project_settings = project_root.join(".0xsy").join("settings.json");
        std::fs::create_dir_all(project_settings.parent().unwrap()).unwrap();
        std::fs::write(
            &project_settings,
            json!({
                "model": "project-model",
                "max_turns": 7,
                "permission_mode": "plan",
                "memory_auto_extract": false
            })
            .to_string(),
        )
        .unwrap();
        let mut base = base_config(&dir);
        base.cwd = project_root.clone();
        base.max_tokens = 4321;

        let env_cfg = effective_config_with_env(&base, &user_path, |name| match name {
            "OXSY_MODEL" => Some(" env-model ".to_string()),
            "OXSY_MAX_TURNS" => Some("3".to_string()),
            "OXSY_AUTO_COMPACT" => Some("true".to_string()),
            "OXSY_MEMORY_AUTO_EXTRACT" => Some("yes".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env_cfg.model, "env-model", "env must beat project/user");
        assert_eq!(env_cfg.max_turns, 3, "env must beat project/user");
        assert!(env_cfg.auto_compact, "env beats user auto_compact=false");
        assert!(env_cfg.memory_auto_extract, "env beats project false");
        assert!(!env_cfg.memory_auto_consolidate, "user value applies");
        assert_eq!(
            env_cfg.permission_mode,
            PermissionMode::Plan,
            "project beats user permission_mode"
        );
        assert_eq!(env_cfg.bash_timeout_ms, 5000, "user key not in project/env");
        assert_eq!(env_cfg.max_tokens, 4321, "untouched base field preserved");
        assert_eq!(env_cfg.cwd, project_root);

        let no_env = effective_config_with_env(&base, &user_path, |_| None).unwrap();
        assert_eq!(no_env.model, "project-model", "project beats user settings");
        assert_eq!(no_env.max_turns, 7);
        assert_eq!(no_env.permission_mode, PermissionMode::Plan);
        assert!(!no_env.memory_auto_extract);
        assert!(!no_env.memory_auto_consolidate);
        assert!(!no_env.auto_compact);
        assert_eq!(no_env.bash_timeout_ms, 5000);

        // Without a project settings file user settings still override the base config.
        let mut no_project_base = base.clone();
        no_project_base.cwd = dir.path().join("no-project");
        no_project_base.model = "base-model".into();
        no_project_base.max_turns = 33;
        let user_only = effective_config_with_env(&no_project_base, &user_path, |_| None).unwrap();
        assert_eq!(user_only.model, "user-model");
        assert_eq!(user_only.max_turns, 9);
        assert_eq!(user_only.permission_mode, PermissionMode::AcceptEdits);
        assert!(!user_only.auto_compact);
        assert_eq!(user_only.max_tokens, 4321);
        assert_eq!(user_only.cwd, no_project_base.cwd);
    }

    #[tokio::test]
    async fn put_config_respects_project_over_user_and_updates_runtime_state() {
        let dir = TempDir::new("cfg-put-priority");
        let project_settings = dir.path().join(".0xsy").join("settings.json");
        std::fs::create_dir_all(project_settings.parent().unwrap()).unwrap();
        std::fs::write(
            &project_settings,
            json!({"model": "project-model", "max_turns": 5}).to_string(),
        )
        .unwrap();
        let user_path = dir.path().join("home").join("settings.json");
        let (app, state) = make_app_state(&dir, user_path);

        let patch = json!({
            "model": "user-model",
            "max_turns": 9,
            "memory_auto_extract": true
        });
        let (st, pv) = req(
            &app,
            "PUT",
            "/api/config",
            serde_json::to_string(&patch).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{pv}");
        assert_eq!(pv["saved"], true);
        assert_eq!(pv["runtime_updated"], true);
        assert_eq!(pv["model"], "project-model", "project overrides user PUT");
        assert_eq!(pv["max_turns"], 5, "project max_turns wins");
        assert_eq!(pv["memory_auto_extract"], true, "user-only key applied");

        let snapshot = state.config_snapshot();
        assert_eq!(snapshot.model, "project-model");
        assert_eq!(snapshot.max_turns, 5);
        assert!(snapshot.memory_auto_extract);

        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(gv["model"], pv["model"]);
        assert_eq!(gv["max_turns"], pv["max_turns"]);
        assert_eq!(gv["memory_auto_extract"], pv["memory_auto_extract"]);
    }

    fn model_entry(id: &str) -> ModelCatalogEntry {
        ModelCatalogEntry {
            id: id.to_string(),
            provider: String::new(),
            display_name: id.to_string(),
            reasoning_levels: vec!["none".into()],
            context_window: None,
            max_output_tokens: None,
        }
    }

    #[tokio::test]
    async fn put_config_validates_model_against_catalog_and_allows_known_forms() {
        let dir = TempDir::new("cfg-model-catalog");
        let settings_path = dir.path().join("home").join("settings.json");
        let state = Arc::new(
            WebState::new(
                base_config(&dir),
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_models(vec![
                model_entry("catalog/model-a"),
                model_entry("model-b"),
            ]),
        );
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));

        // Unknown model -> 400, nothing persisted.
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"model":"not-in-catalog"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap().contains("unknown model"), "{v}");
        assert!(!settings_path.exists(), "invalid model must not be saved");
        assert_eq!(state.config_snapshot().model, "runtime-model");

        // The current configured model remains accepted even if absent from the catalog.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"runtime-model"}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["model"], "runtime-model");

        // Catalog model -> 200 and persisted.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"model-b"}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["model"], "model-b");
        assert_eq!(state.config_snapshot().model, "model-b");

        // Prefixed catalog form (`openai/model-b`) is accepted.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"openai/model-b"}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["model"], "openai/model-b");

        // Offline (empty catalog) accepts arbitrary models.
        let offline_dir = TempDir::new("cfg-model-offline");
        let offline_path = offline_dir.path().join("settings.json");
        let offline_app = make_app(&offline_dir, offline_path);
        let (st, v) = req(&offline_app, "PUT", "/api/config", br#"{"model":"anything/at-all"}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["model"], "anything/at-all");
    }

    #[tokio::test]
    async fn put_config_model_provider_failure_rejects_without_writing_or_changing_ctx() {
        let dir = TempDir::new("cfg-hot-failure");
        let settings_path = dir.path().join("home").join("settings.json");
        let primary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let factory: LlmFactory = Arc::new(|model: &str| {
            Err(LlmError::new(format!("provider unavailable for {model}")))
        });
        let state = Arc::new(
            WebState::new(
                base_config(&dir),
                Arc::clone(&primary),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_llm_factory(factory),
        );
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));

        // Build an idle slot context using the current runtime model.
        let slot = state.slot("cfg-hot-session");
        let ctx = super::super::runner::build_context(&state, "cfg-hot-session", &slot).unwrap();
        assert_eq!(ctx.model, "runtime-model");
        *slot.ctx.lock().await = Some(ctx);

        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"bad-model"}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().is_some_and(|e| e.contains("bad-model")),
            "expected provider build error: {v}"
        );
        assert!(
            !settings_path.exists(),
            "a rejected model must never be written to settings.json"
        );
        assert_eq!(state.config_snapshot().model, "runtime-model");

        // The slot keeps its old model/provider pair consistent.
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().expect("context still stored");
            assert_eq!(ctx.model, "runtime-model", "failed hot reload must not change ctx.model");
            assert!(
                Arc::ptr_eq(&ctx.llm, &primary),
                "failed hot reload must keep the old provider"
            );
        }
    }

    #[tokio::test]
    async fn put_config_retries_rejected_model_once_factory_recovers() {
        let dir = TempDir::new("cfg-hot-retry");
        let settings_path = dir.path().join("home").join("settings.json");
        let primary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let secondary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let recover = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recover_for_factory = Arc::clone(&recover);
        let secondary_for_factory = Arc::clone(&secondary);
        let factory: LlmFactory = Arc::new(move |model: &str| {
            if recover_for_factory.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(Arc::clone(&secondary_for_factory))
            } else {
                Err(LlmError::new(format!("provider unavailable for {model}")))
            }
        });
        let state = Arc::new(
            WebState::new(
                base_config(&dir),
                Arc::clone(&primary),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_llm_factory(factory),
        );
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));

        let slot = state.slot("cfg-hot-retry-session");
        let ctx = super::super::runner::build_context(&state, "cfg-hot-retry-session", &slot).unwrap();
        assert_eq!(ctx.model, "runtime-model");
        *slot.ctx.lock().await = Some(ctx);

        // First PUT fails to build the provider: 400, nothing persisted, slot unchanged.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"recovered-model"}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(!settings_path.exists(), "rejected PUT must not create settings.json");
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().unwrap();
            assert_eq!(ctx.model, "runtime-model");
            assert!(Arc::ptr_eq(&ctx.llm, &primary));
        }

        // Once the provider can be built, the PUT succeeds and applies the hot reload.
        recover.store(true, std::sync::atomic::Ordering::SeqCst);
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"recovered-model"}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["saved"], true);
        assert_eq!(v["runtime_updated"], true, "hot reload must apply: {v}");
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().unwrap();
            assert_eq!(ctx.model, "recovered-model");
            assert!(Arc::ptr_eq(&ctx.llm, &secondary));
        }
        // A subsequent no-op PUT does not re-apply (config_seen now matches the current config).
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"recovered-model"}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["runtime_updated"], false, "already-synced slot is not re-applied: {v}");
        assert!(settings_path.exists());
    }

    #[tokio::test]
    async fn put_config_rejects_invalid_disk_settings_and_cross_field_validation() {
        let dir = TempDir::new("cfg-strict");
        let settings_path = dir.path().join("home").join("settings.json");
        std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        std::fs::write(&settings_path, br#"{"max_turns":0}"#).unwrap();
        let (app, state) = make_app_state(&dir, settings_path.clone());

        // Strict effective_config: invalid on-disk setting is rejected by GET.
        let (st, v) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains("max_turns")), "{v}");

        // PUT of an unrelated key must not inject max_turns=0 into the runtime; file untouched.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"auto_compact":true}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().is_some_and(|e| e.contains("max_turns")), "{v}");
        assert_eq!(state.config_snapshot().max_turns, crate::config::DEFAULT_MAX_TURNS);
        assert_eq!(std::fs::read_to_string(&settings_path).unwrap(), r#"{"max_turns":0}"#);

        // A PUT that actually fixes the invalid value is accepted.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"max_turns":5}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["max_turns"], 5);
        let after = std::fs::read_to_string(&settings_path).unwrap();
        assert!(after.contains("\"max_turns\": 5"), "{after}");

        // Cross-field validation: retry base > max is rejected before writing.
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"llm_retry_base_ms":9000,"llm_retry_max_ms":100}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            v["error"].as_str().is_some_and(|e| e.contains("llm_retry")),
            "{v}"
        );
        let unchanged = std::fs::read_to_string(&settings_path).unwrap();
        assert_eq!(unchanged, after, "rejected cross-field patch must not be written");

        // Zero / negative values are rejected before writing.
        for bad in [
            br#"{"max_turns":0}"#.as_slice(),
            br#"{"bash_timeout_ms":0}"#.as_slice(),
            br#"{"max_tokens":-5}"#.as_slice(),
            br#"{"provider":"gemini"}"#.as_slice(),
        ] {
            let (st, v) = req(&app, "PUT", "/api/config", bad).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
            assert_eq!(std::fs::read_to_string(&settings_path).unwrap(), after);
        }
    }

    #[tokio::test]
    async fn put_config_rolls_back_and_returns_422_when_slot_hot_reload_fails() {
        let dir = TempDir::new("cfg-hot-rollback");
        let settings_path = dir.path().join("home").join("settings.json");
        let primary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let secondary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        // Probe call succeeds; the slot's apply_model_override call fails.
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_factory = Arc::clone(&calls);
        let secondary_for_factory = Arc::clone(&secondary);
        let factory: LlmFactory = Arc::new(move |model: &str| {
            let call = calls_for_factory.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                Ok(Arc::clone(&secondary_for_factory))
            } else {
                Err(LlmError::new(format!("boom for {model}")))
            }
        });
        let state = Arc::new(
            WebState::new(
                base_config(&dir),
                Arc::clone(&primary),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_llm_factory(factory),
        );
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));
        let slot = state.slot("cfg-rollback-session");
        let ctx = super::super::runner::build_context(&state, "cfg-rollback-session", &slot).unwrap();
        *slot.ctx.lock().await = Some(ctx);

        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model":"flaky-model"}"#).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert!(
            v["error"].as_str().is_some_and(|e| e.contains("flaky-model")),
            "{v}"
        );
        assert!(!settings_path.exists(), "rolled back PUT must not write settings");
        assert_eq!(state.config_snapshot().model, "runtime-model");
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().unwrap();
            assert_eq!(ctx.model, "runtime-model");
            assert!(Arc::ptr_eq(&ctx.llm, &primary));
        }
    }

    #[tokio::test]
    async fn put_config_persists_provider_hooks_permissions_and_result_budget() {
        let dir = TempDir::new("cfg-provider-hooks");
        let settings_path = dir.path().join("home").join("settings.json");
        let (app, state) = make_app_state(&dir, settings_path.clone());
        let patch = json!({
            "provider": "openai",
            "max_result_size_chars": 18_000,
            "hooks": {"PreToolUse": [{"matcher": "bash", "command": "echo hook"}]},
            "permissions": {"deny": ["write(*)"]}
        });
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            serde_json::to_string(&patch).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["provider"], "openai");
        assert_eq!(v["max_result_size_chars"], 18_000);
        assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(v["permissions"]["deny"], json!(["write(*)"]));
        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{gv}");
        assert_eq!(gv["provider"], "openai");
        assert_eq!(gv["max_result_size_chars"], 18_000);
        assert_eq!(gv["hooks"]["PreToolUse"][0]["command"], "echo hook");
        assert_eq!(gv["permissions"]["deny"], json!(["write(*)"]));
        // The runtime snapshot reflects the hot-reloaded values so runner diff syncs them.
        let snapshot = state.config_snapshot();
        assert_eq!(snapshot.provider.as_deref(), Some("openai"));
        assert_eq!(snapshot.max_result_size_chars, 18_000);
        assert_eq!(snapshot.hooks.pre_tool_use.len(), 1);
        assert_eq!(snapshot.permissions.deny, vec!["write(*)".to_string()]);
    }

    #[tokio::test]
    async fn put_config_reports_restart_required_only_for_changed_effective_values() {
        let dir = TempDir::new("cfg-restart-required");
        let settings_path = dir.path().join("home").join("settings.json");
        let app = make_app(&dir, settings_path.clone());

        // Model settings now take effect on the next request, so no restart_required.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"max_tokens":4096}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(v.get("restart_required").is_none(), "max_tokens applies without restart: {v}");
        assert_eq!(v["runtime_updated"], true);

        // Same value again -> effective config unchanged, no restart_required.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"max_tokens":4096}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(v.get("restart_required").is_none(), "no-op patch: {v}");

        // Mixed patch: only browser_headless (new instances only) is still reported.
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"max_tokens":4096,"browser_headless":false,"max_turns":12}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["restart_required"], json!(["browser_headless"]));
        assert_eq!(v["runtime_updated"], true);

        // Project settings override max_tokens -> a differing user value has no effective
        // change and must not be reported as restart_required.
        let dir2 = TempDir::new("cfg-restart-project");
        let project_settings = dir2.path().join(".0xsy").join("settings.json");
        std::fs::create_dir_all(project_settings.parent().unwrap()).unwrap();
        std::fs::write(&project_settings, br#"{"max_tokens":2048}"#).unwrap();
        let user_path = dir2.path().join("home").join("settings.json");
        let project_app = make_app(&dir2, user_path);
        let (st, before) = req(&project_app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{before}");
        assert_eq!(before["max_tokens"], 2048);
        let (st, v) = req(&project_app, "PUT", "/api/config", br#"{"max_tokens":8000}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["max_tokens"], 2048, "project layer still wins");
        assert!(
            v.get("restart_required").is_none(),
            "effective max_tokens did not change: {v}"
        );
    }

    #[test]
    fn effective_config_merges_model_limits_across_settings_layers() {
        let dir = TempDir::new("cfg-limits-layers");
        let user_path = dir.path().join("home").join("settings.json");
        std::fs::create_dir_all(user_path.parent().unwrap()).unwrap();
        std::fs::write(
            &user_path,
            json!({"model_limits": {
                "user/model": {"context_window": 100_000},
                "shared/model": {"context_window": 110_000}
            }})
            .to_string(),
        )
        .unwrap();
        let project_root = dir.path().join("proj");
        let project_settings = project_root.join(".0xsy").join("settings.json");
        std::fs::create_dir_all(project_settings.parent().unwrap()).unwrap();
        std::fs::write(
            &project_settings,
            json!({"model_limits": {
                "project/model": {"context_window": 200_000},
                "shared/model": {"context_window": 220_000}
            }})
            .to_string(),
        )
        .unwrap();
        let mut base = base_config(&dir);
        base.cwd = project_root;
        let effective = effective_config_with_env(&base, &user_path, |_| None).unwrap();
        assert_eq!(
            effective.model_limits.get("user/model").map(|limits| limits.context_window),
            Some(100_000)
        );
        assert_eq!(
            effective.model_limits.get("project/model").map(|limits| limits.context_window),
            Some(200_000)
        );
        assert_eq!(
            effective.model_limits.get("shared/model").map(|limits| limits.context_window),
            Some(220_000),
            "project layer overrides the same model id"
        );
    }

    #[tokio::test]
    async fn put_config_model_limits_replace_clear_roundtrip_and_hot_reload_ctx() {
        let dir = TempDir::new("cfg-model-limits-put");
        let settings_path = dir.path().join("home").join("settings.json");
        let (app, state) = make_app_state(&dir, settings_path.clone());
        let slot = state.slot("cfg-model-limits-session");
        let ctx =
            super::super::runner::build_context(&state, "cfg-model-limits-session", &slot).unwrap();
        slot.record_config_seen(state.config_snapshot());
        *slot.ctx.lock().await = Some(ctx);

        // Valid PUT with two overrides; max_output_tokens 0 is normalized to omitted.
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"model_limits":{"runtime-model":{"context_window":200000,"max_output_tokens":8192},"gpt-5.4":{"context_window":150000,"max_output_tokens":0}}}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["saved"], true);
        assert_eq!(v["runtime_updated"], true, "{v}");
        assert_eq!(v["model_limits"]["runtime-model"]["context_window"], 200_000);
        assert_eq!(v["model_limits"]["runtime-model"]["max_output_tokens"], 8_192);
        assert_eq!(v["model_limits"]["gpt-5.4"]["context_window"], 150_000);
        assert!(
            v["model_limits"]["gpt-5.4"].get("max_output_tokens").is_none(),
            "{v}"
        );

        // Runtime snapshot + existing slot context receive the override (hot reload).
        let snapshot = state.config_snapshot();
        assert_eq!(
            snapshot.model_limits.get("runtime-model"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) })
        );
        assert_eq!(
            snapshot.model_limits.get("gpt-5.4"),
            Some(&ModelLimits { context_window: 150_000, max_output_tokens: None })
        );
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().unwrap();
            assert_eq!(
                ctx.model_limits.get("runtime-model").map(|limits| limits.context_window),
                Some(200_000),
                "model_limits changes are hot-applied to existing contexts"
            );
            assert_eq!(
                ctx.model_limits.get("gpt-5.4").map(|limits| limits.context_window),
                Some(150_000)
            );
        }

        // Persisted normalized map survives GET and ConfigJson round-trip.
        let raw: Value =
            serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(raw["model_limits"]["runtime-model"]["context_window"], 200_000);
        assert_eq!(raw["model_limits"]["runtime-model"]["max_output_tokens"], 8_192);
        assert!(raw["model_limits"]["gpt-5.4"].get("max_output_tokens").is_none());
        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{gv}");
        assert_eq!(gv["model_limits"], v["model_limits"]);
        let cfg_json = ConfigJson::from_config(&snapshot);
        let roundtrip: ConfigJson =
            serde_json::from_value(serde_json::to_value(&cfg_json).unwrap()).unwrap();
        assert_eq!(roundtrip.model_limits, cfg_json.model_limits);
        assert_eq!(roundtrip.model_limits.len(), 2);

        // Invalid model_limits return 400 and leave settings/runtime untouched.
        let after_valid = std::fs::read_to_string(&settings_path).unwrap();
        for bad in [
            br#"{"model_limits":"nope"}"#.as_slice(),
            br#"{"model_limits":{"":{"context_window":1000}}}"#.as_slice(),
            br#"{"model_limits":{"runtime-model":{"context_window":999}}}"#.as_slice(),
            br#"{"model_limits":{"runtime-model":{}}}"#.as_slice(),
            br#"{"model_limits":{"runtime-model":{"context_window":1000,"max_output_tokens":-1}}}"#
                .as_slice(),
        ] {
            let (st, ev) = req(&app, "PUT", "/api/config", bad).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{ev}");
            assert!(ev["error"].is_string(), "{ev}");
        }
        assert_eq!(std::fs::read_to_string(&settings_path).unwrap(), after_valid);
        assert_eq!(
            state.config_snapshot().model_limits.len(),
            2,
            "rejected PUT must not change runtime limits"
        );

        // A later PUT replaces the whole override set: omitted ids are removed.
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"model_limits":{"gpt-5.4":{"context_window":160000}}}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let snapshot = state.config_snapshot();
        assert!(
            !snapshot.model_limits.contains_key("runtime-model"),
            "omitted id is removed: {:?}",
            snapshot.model_limits
        );
        assert_eq!(
            snapshot.model_limits.get("gpt-5.4"),
            Some(&ModelLimits { context_window: 160_000, max_output_tokens: None })
        );
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().unwrap();
            // Settings override removed: `runtime-model` has no gateway/ZCode-specific window
            // metadata, so it leaves `model_limits` and autocompact falls back to the flat
            // `auto_compact_threshold_tokens` (no fabricated 1M window). The explicit gpt-5.4
            // override remains.
            assert_eq!(
                ctx.model_limits.get("runtime-model"),
                None,
                "removed override must not fall back to a fabricated catch-all window"
            );
            assert_eq!(
                ctx.model_limits.get("gpt-5.4").map(|limits| limits.context_window),
                Some(160_000)
            );
        }

        // Empty map clears all overrides.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model_limits":{}}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["model_limits"], json!({}));
        assert!(state.config_snapshot().model_limits.is_empty());
        {
            let guard = slot.ctx.lock().await;
            let ctx = guard.as_ref().unwrap();
            assert!(
                ctx.model_limits.is_empty(),
                "clearing settings overrides leaves no settings override entries (unknown models use flat threshold): {:?}",
                ctx.model_limits
            );
        }
        let raw: Value =
            serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(raw["model_limits"], json!({}));
        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{gv}");
        assert_eq!(gv["model_limits"], json!({}));
    }

    #[test]
    fn effective_config_model_limits_ignore_stale_base_and_layer_user_project() {
        let dir = TempDir::new("cfg-limits-stale-base");
        let mut base = base_config(&dir);
        base.model_limits.insert(
            "stale/removed".into(),
            ModelLimits { context_window: 999_999, max_output_tokens: None },
        );
        base.model_limits.insert(
            "shared/model".into(),
            ModelLimits { context_window: 888_888, max_output_tokens: None },
        );
        let user = serde_json::from_value::<Map<String, Value>>(json!({
            "model_limits": {
                "user/only": {"context_window": 120_000},
                "shared/model": {"context_window": 110_000}
            }
        }))
        .unwrap();
        let project = serde_json::from_value::<Map<String, Value>>(json!({
            "model_limits": {
                "project/only": {"context_window": 210_000},
                "shared/model": {"context_window": 220_000}
            }
        }))
        .unwrap();
        let eff = effective_config_from_maps(&base, Some(&user), Some(&project), |_| None).unwrap();
        assert!(!eff.model_limits.contains_key("stale/removed"));
        assert_eq!(
            eff.model_limits.get("user/only").map(|l| l.context_window),
            Some(120_000)
        );
        assert_eq!(
            eff.model_limits.get("project/only").map(|l| l.context_window),
            Some(210_000)
        );
        assert_eq!(
            eff.model_limits.get("shared/model").map(|l| l.context_window),
            Some(220_000)
        );

        // Clearing user model_limits while project still has entries keeps only project entries.
        let empty = Map::new();
        let eff2 = effective_config_from_maps(&eff, Some(&empty), Some(&project), |_| None).unwrap();
        assert!(!eff2.model_limits.contains_key("user/only"));
        assert!(!eff2.model_limits.contains_key("stale/removed"));
        assert_eq!(eff2.model_limits.len(), 2);
    }

    #[tokio::test]
    async fn put_config_model_limits_clear_keeps_catalog_metadata() {
        let dir = TempDir::new("cfg-model-limits-catalog");
        let settings_path = dir.path().join("home").join("settings.json");
        let mut cfg = base_config(&dir);
        cfg.model_limits.insert(
            "catalog/model".into(),
            ModelLimits { context_window: 1_000_000, max_output_tokens: Some(128_000) },
        );
        let state = Arc::new(
            WebState::new(
                cfg,
                Arc::new(ScriptedProvider::new(vec![])),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_models(vec![ModelCatalogEntry {
                id: "catalog/model".into(),
                provider: "catalog".into(),
                display_name: "model".into(),
                reasoning_levels: vec!["none".into()],
                context_window: Some(1_000_000),
                max_output_tokens: Some(128_000),
            }]),
        );
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));

        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"model_limits":{"catalog/model":{"context_window":200000,"max_output_tokens":8192}}}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            state.config_snapshot().model_limits.get("catalog/model"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) }),
            "settings override wins over catalog metadata"
        );

        let (st, v) = req(&app, "PUT", "/api/config", br#"{"model_limits":{}}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["model_limits"], json!({}));
        assert!(
            state.config_snapshot().model_limits.get("catalog/model").is_none(),
            "settings overrides are cleared; Config.model_limits stays override-only"
        );
        let effective = state.effective_model_limits_for(&state.config_snapshot());
        assert_eq!(
            effective.get("catalog/model"),
            Some(&ModelLimits { context_window: 1_000_000, max_output_tokens: Some(128_000) }),
            "catalog metadata survives clearing settings overrides in the runtime effective map"
        );
    }

    #[test]
    fn write_user_settings_serializes_concurrent_read_modify_writes() {
        let dir = TempDir::new("cfg-concurrent-write");
        let path = dir.path().join("home").join("settings.json");
        let mut keys: Vec<String> = WHITELIST_KEYS.iter().map(|k| k.to_string()).collect();
        keys.sort();
        // Seed with an existing custom key that must be preserved under concurrency.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, br#"{"custom":"keep-me"}"#).unwrap();

        let path = PathBuf::from(&path);
        std::thread::scope(|scope| {
            for key in &keys {
                let path = path.clone();
                let key = key.clone();
                scope.spawn(move || {
                    let mut patch = Map::new();
                    let value = match key.as_str() {
                        "model" => json!("concurrent-model"),
                        "permission_mode" => json!("plan"),
                        "reasoning_effort" => json!("high"),
                        "max_turns" => json!(9),
                        "subagent_max_turns" => json!(25),
                        "max_tokens" => json!(2048),
                        "auto_compact" | "microcompact" | "memory_auto_extract"
                        | "memory_auto_consolidate" | "browser_headless"
                        | "browser_block_private" => json!(true),
                        "auto_compact_threshold_tokens" => json!(50_000),
                        "bash_timeout_ms" => json!(5_000),
                        "browser_idle_timeout_ms" => json!(1_000),
                        "llm_max_retries" => json!(2),
                        "llm_retry_base_ms" => json!(250),
                        "llm_retry_max_ms" => json!(3_000),
                        EXTRA_MODELS_KEY => json!(["backup-a"]),
                        "provider" => json!("anthropic"),
                        "max_result_size_chars" => json!(15_000),
                        "hooks" => json!({"PreToolUse": []}),
                        "permissions" => json!({"allow": ["bash(echo *)"]}),
                        "risk_gate" => json!({"enabled": true, "level": "high_and_medium", "exempt_paths": []}),
                        "model_limits" => json!({"concurrent/model": {"context_window": 100_000}}),
                        "asset_rate_per_sec" => json!(30),
                        "auto_add_dictionary" => json!(false),
                        "fofa_key" | "quake_key" | "yingtu_key" | "shodan_key"
                        | "fengniao_key" => json!("PLACEHOLDER_CONCURRENT_KEY_1234"),
                        "log_retention_days" => json!(15),
                        "project_env_enabled" => json!(true),
                        "project_env_image" => json!("oxsy-agent/project-env"),
                        "project_env_idle_minutes" => json!(30),
                        other => panic!("unhandled whitelist key {other}"),
                    };
                    patch.insert(key, value);
                    write_user_settings(&path, &patch).unwrap();
                });
            }
        });

        let raw: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["custom"], "keep-me");
        for key in &keys {
            assert!(
                raw.get(key).is_some(),
                "concurrent write lost key `{key}`: {raw}"
            );
        }
    }

    #[test]
    fn auto_add_dictionary_is_whitelisted_validated_and_applied() {
        let patch = json!({"auto_add_dictionary": false});
        let clean = validate_patch(patch.as_object().unwrap()).unwrap();
        assert_eq!(clean.get("auto_add_dictionary"), Some(&json!(false)));
        let mut cfg = Config::default();
        assert!(cfg.auto_add_dictionary);
        apply_settings_map_to_config(&mut cfg, &clean);
        assert!(!cfg.auto_add_dictionary);
        assert!(!ConfigJson::from_config(&cfg).auto_add_dictionary);
        assert!(validate_patch(json!({"auto_add_dictionary": "false"}).as_object().unwrap()).is_err());
    }

    #[test]
    fn asset_rate_per_sec_is_whitelisted_validated_and_applied() {
        let patch = json!({"asset_rate_per_sec": 35});
        let clean = validate_patch(patch.as_object().unwrap()).unwrap();
        assert_eq!(clean.get("asset_rate_per_sec"), Some(&json!(35)));
        let mut cfg = Config::default();
        apply_settings_map_to_config(&mut cfg, &clean);
        assert_eq!(cfg.asset_rate_per_sec, 35);
        assert_eq!(ConfigJson::from_config(&cfg).asset_rate_per_sec, 35);
        for bad in [json!(0), json!(-1), json!("20"), json!(1.5), json!(u64::MAX)] {
            let patch = json!({"asset_rate_per_sec": bad});
            assert!(
                validate_patch(patch.as_object().unwrap()).is_err(),
                "should reject {bad}"
            );
        }
    }

    #[tokio::test]
    async fn provider_keys_get_only_status_and_put_saves_preserves_and_clears() {
        let dir = TempDir::new("cfg-provider-keys");
        let settings_path = dir.path().join("home").join("settings.json");
        // Existing settings file with unrelated keys must be preserved on save.
        crate::assets::ce_sources::test_support::write_settings_file(
            &settings_path,
            r#"{"custom_user_key":{"keep":true},"mcp_servers":{"fs":{"command":"echo"}}}"#,
        );
        let (app, _state) = make_app_state(&dir, settings_path.clone());

        let (st, v) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        for key in ["fofa_key", "quake_key", "yingtu_key", "shodan_key"] {
            assert_eq!(v[key], json!({"configured": false, "hint": ""}), "{key}: {v}");
        }
        assert!(v["fengniao_key"]["configured"].is_boolean());
        assert!(v["fengniao_key"]["hint"].is_string());
        assert!(!v.to_string().contains("PLACEHOLDER"));

        let entries = [
            ("fofa_key", "PLACEHOLDER_FOFA_SAVED_KEY_1111", "1111"),
            ("quake_key", "PLACEHOLDER_QUAKE_SAVED_KEY_2222", "2222"),
            ("yingtu_key", "PLACEHOLDER_YINGTU_SAVED_KEY_3333", "3333"),
            ("shodan_key", "PLACEHOLDER_SHODAN_SAVED_KEY_4444", "4444"),
            ("fengniao_key", "PLACEHOLDER_FN_SAVED_KEY_5555", "5555"),
        ];
        let mut patch = Map::new();
        for (key, value, _) in entries {
            patch.insert(key.to_string(), json!(value));
        }
        let body = serde_json::to_vec(&Value::Object(patch)).unwrap();
        let (st, v) = req(&app, "PUT", "/api/config", &body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["saved"], true);
        let response_text = v.to_string();
        for (key, value, hint) in entries {
            assert_eq!(v[key], json!({"configured": true, "hint": hint}), "{key}: {v}");
            assert!(!response_text.contains(value), "plaintext {key} leaked in PUT response");
        }
        // Stored file keeps every saved key and the pre-existing unrelated settings.
        let stored: Value = serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        for (key, value, _) in entries {
            assert_eq!(stored[key], json!(value), "stored {key}");
        }
        assert_eq!(stored["custom_user_key"], json!({"keep": true}));
        assert!(stored["mcp_servers"]["fs"]["command"].is_string());

        // GET after save returns the same status-only view (never plaintext).
        let (st, v) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let text = v.to_string();
        for (key, value, hint) in entries {
            assert_eq!(v[key], json!({"configured": true, "hint": hint}), "{key}: {v}");
            assert!(!text.contains(value), "plaintext {key} leaked in GET response");
        }

        // Replace one key and clear another with an empty string.
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"fofa_key":"PLACEHOLDER_FOFA_REPLACED_KEY_9999","quake_key":""}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["fofa_key"], json!({"configured": true, "hint": "9999"}));
        assert_eq!(v["quake_key"], json!({"configured": false, "hint": ""}));
        let (st, v) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["fofa_key"], json!({"configured": true, "hint": "9999"}));
        assert_eq!(v["quake_key"], json!({"configured": false, "hint": ""}));
        let stored: Value = serde_json::from_str(&std::fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(stored["fofa_key"], json!("PLACEHOLDER_FOFA_REPLACED_KEY_9999"));
        assert_eq!(stored["quake_key"], json!(""));
        assert_eq!(stored["custom_user_key"], json!({"keep": true}));

        // First use: settings file (and parent dir) does not exist yet but saving still succeeds.
        let fresh_path = dir.path().join("fresh").join("settings.json");
        assert!(!fresh_path.exists());
        let (fresh_app, _) = make_app_state(&dir, fresh_path.clone());
        let (st, v) = req(
            &fresh_app,
            "PUT",
            "/api/config",
            br#"{"fengniao_key":"PLACEHOLDER_FN_FRESH_KEY_7777"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["fengniao_key"], json!({"configured": true, "hint": "7777"}));
        assert!(fresh_path.is_file(), "settings file must be auto-created");
        let stored: Value = serde_json::from_str(&std::fs::read_to_string(&fresh_path).unwrap()).unwrap();
        assert_eq!(stored["fengniao_key"], json!("PLACEHOLDER_FN_FRESH_KEY_7777"));

        // Invalid key values are rejected without echoing the value.
        let (st, v) = req(&fresh_app, "PUT", "/api/config", br#"{"fofa_key":123456}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(!v.to_string().contains("123456"), "{v}");
        let (st, v) = req(
            &fresh_app,
            "PUT",
            "/api/config",
            b"{\"fofa_key\":\"bad\\nvalue\"}",
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
        assert!(!v.to_string().contains("value"), "{v}");
    }

    #[tokio::test]
    async fn provider_key_save_takes_effect_without_restart() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("cfg-key-hot").await;
        let dir = TempDir::new("cfg-key-hot-dir");
        let settings_path = default_settings_path();
        let (app, _state) = make_app_state(&dir, settings_path.clone());
        let source = crate::assets::ce_sources::CeSettingsSource::new(dir.path())
            .with_user_settings_path(&settings_path)
            .with_project_settings_path(dir.path().join(".0xsy").join("settings.json"))
            .with_env_map(HashMap::new());
        use crate::assets::ce_sources::CePlatform;
        let key1 = "PLACEHOLDER_HOT_FOFA_KEY_AAAA";
        let key2 = "PLACEHOLDER_HOT_FOFA_KEY_BBBB";
        assert!(!source.lookup(CePlatform::Fofa).is_configured());

        let body = json!({"fofa_key": key1}).to_string();
        let (st, v) = req(&app, "PUT", "/api/config", body.as_bytes()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let resolved = source.lookup(CePlatform::Fofa);
        assert!(resolved.is_configured());
        assert_eq!(resolved.resolve(CePlatform::Fofa).unwrap().key, key1);

        let body = json!({"fofa_key": key2}).to_string();
        let (st, v) = req(&app, "PUT", "/api/config", body.as_bytes()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(source.lookup(CePlatform::Fofa).resolve(CePlatform::Fofa).unwrap().key, key2);

        let (st, v) = req(&app, "PUT", "/api/config", br#"{"fofa_key":""}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(!source.lookup(CePlatform::Fofa).is_configured());

        // Fengniao key saved through the API is visible to Config::load immediately.
        let body = json!({"fengniao_key": "PLACEHOLDER_HOT_FN_KEY_CCCC"}).to_string();
        let (st, v) = req(&app, "PUT", "/api/config", body.as_bytes()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let cfg = Config::load(dir.path()).unwrap();
        assert_eq!(cfg.fengniao_key.as_deref(), Some("PLACEHOLDER_HOT_FN_KEY_CCCC"));

        // log_retention_days is whitelisted, validated and applied.
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"log_retention_days":7}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["log_retention_days"], 7);
        assert_eq!(Config::load(dir.path()).unwrap().log_retention_days, 7);
        for bad in [json!(0), json!(-1), json!("30"), json!(1.5)] {
            let body = json!({"log_retention_days": bad}).to_string();
            let (st, _) = req(&app, "PUT", "/api/config", body.as_bytes()).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "should reject {bad}");
        }
    }

    #[tokio::test]
    async fn provider_connection_test_uses_saved_key_and_scrubs_errors() {
        use crate::assets::ce_sources::test_support::{MockReply, start_mock};
        const FOFA_KEY: &str = "PLACEHOLDER_TEST_FOFA_KEY_A1B2";
        const QUAKE_KEY: &str = "PLACEHOLDER_TEST_QUAKE_KEY_C3D4";
        const YINGTU_KEY: &str = "PLACEHOLDER_TEST_YINGTU_KEY_E5F6";
        const SHODAN_KEY: &str = "PLACEHOLDER_TEST_SHODAN_KEY_G7H8";
        const FN_KEY: &str = "PLACEHOLDER_TEST_FN_KEY_I9J0";
        const WRONG_KEY: &str = "PLACEHOLDER_WRONG_PROVIDER_KEY_0000";

        let mock = start_mock(move |req| {
            match req.path.as_str() {
                "/api/v1/info/my" => {
                    let key = req.query_value("key").unwrap_or("");
                    if key == FOFA_KEY {
                        MockReply::json(r#"{"username":"tester","isvip":false}"#)
                    } else {
                        MockReply::status(
                            401,
                            json!({"error": format!("invalid key {key}")}).to_string(),
                        )
                    }
                }
                "/api/v3/search/quake_service" => {
                    let key = req.header("x-quaketoken").unwrap_or("");
                    if key == QUAKE_KEY {
                        MockReply::json(r#"{"code":0,"data":[]}"#)
                    } else {
                        MockReply::json(r#"{"code":401,"message":"invalid token"}"#)
                    }
                }
                "/openApi/search" => {
                    let key = req.query_value("api-key").unwrap_or("");
                    if key == YINGTU_KEY {
                        MockReply::json(r#"{"code":200,"data":{"arr":[]}}"#)
                    } else {
                        MockReply::json(r#"{"code":401,"message":"invalid api key"}"#)
                    }
                }
                "/dns/domain/example.com" => {
                    let key = req.query_value("key").unwrap_or("");
                    if key == SHODAN_KEY {
                        MockReply::json(r#"{"domain":"example.com","subdomains":[]}"#)
                    } else {
                        MockReply::json(json!({"error": format!("Invalid API key {key}")}).to_string())
                    }
                }
                "/prod-qbb-api/skills/searchHint" => {
                    let key = req.query_value("apikey").unwrap_or("");
                    if key == FN_KEY {
                        MockReply::json(r#"{"code":200,"success":true,"data":[]}"#)
                    } else {
                        MockReply::json(
                            json!({"code": 9999, "success": false, "msg": format!("invalid apikey {key}")})
                                .to_string(),
                        )
                    }
                }
                _ => MockReply::status(404, r#"{"error":"not found"}"#),
            }
        })
        .await;
        let fn_base = format!("{}/prod-qbb-api", mock.base);
        let _guard_fofa = provider_test_override::BaseGuard::set("fofa", &mock.base);
        let _guard_quake = provider_test_override::BaseGuard::set("quake", &mock.base);
        let _guard_yingtu = provider_test_override::BaseGuard::set("yingtu", &mock.base);
        let _guard_shodan = provider_test_override::BaseGuard::set("shodan", &mock.base);
        let _guard_fn = provider_test_override::BaseGuard::set("fengniao", &fn_base);

        let dir = TempDir::new("cfg-provider-test");
        let settings_path = dir.path().join("settings.json");
        // Local mock lives on loopback: allow private addresses for this test state only.
        let mut cfg = base_config(&dir);
        cfg.browser_block_private = false;
        let state = Arc::new(WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let app = router_with_path(settings_path).with_state(Arc::clone(&state));
        let body = json!({
            "fofa_key": FOFA_KEY,
            "quake_key": QUAKE_KEY,
            "yingtu_key": YINGTU_KEY,
            "shodan_key": SHODAN_KEY,
            "fengniao_key": FN_KEY,
        })
        .to_string();
        let (st, v) = req(&app, "PUT", "/api/config", body.as_bytes()).await;
        assert_eq!(st, StatusCode::OK, "{v}");

        for provider in ["fofa", "quake", "yingtu", "shodan", "fengniao"] {
            let (st, v) = req(
                &app,
                "POST",
                &format!("/api/config/providers/{provider}/test"),
                b"",
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{provider}: {v}");
            assert_eq!(v["ok"], true, "{provider}: {v}");
            assert!(v["latency_ms"].is_u64(), "{provider}: {v}");
            assert!(v["error"].is_null(), "{provider}: {v}");
            let text = v.to_string();
            for key in [FOFA_KEY, QUAKE_KEY, YINGTU_KEY, SHODAN_KEY, FN_KEY] {
                assert!(!text.contains(key), "{provider} response leaked key: {text}");
            }
        }
        // Each mock request carried the saved key (no request without credentials).
        let requests = mock.requests();
        assert_eq!(requests.len(), 5, "one minimal query per provider");
        assert!(requests.iter().any(|r| r.path == "/api/v1/info/my" && r.query_value("key") == Some(FOFA_KEY)));
        assert!(requests.iter().any(|r| r.path == "/api/v3/search/quake_service" && r.header("x-quaketoken") == Some(QUAKE_KEY)));
        assert!(requests.iter().any(|r| r.path == "/openApi/search" && r.query_value("api-key") == Some(YINGTU_KEY)));
        assert!(requests.iter().any(|r| r.path == "/dns/domain/example.com" && r.query_value("key") == Some(SHODAN_KEY)));
        assert!(requests.iter().any(|r| r.path == "/prod-qbb-api/skills/searchHint" && r.query_value("apikey") == Some(FN_KEY)));

        // Failure paths: ok=false with sanitized errors (echoed key and query params masked).
        let body = json!({"fofa_key": WRONG_KEY, "fengniao_key": WRONG_KEY}).to_string();
        let (st, _) = req(&app, "PUT", "/api/config", body.as_bytes()).await;
        assert_eq!(st, StatusCode::OK);
        for provider in ["fofa", "fengniao"] {
            let (st, v) = req(
                &app,
                "POST",
                &format!("/api/config/providers/{provider}/test"),
                b"",
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{provider}: {v}");
            assert_eq!(v["ok"], false, "{provider}: {v}");
            assert!(v["latency_ms"].is_u64(), "{provider}: {v}");
            let error = v["error"].as_str().unwrap_or("");
            assert!(!error.is_empty(), "{provider}: {v}");
            assert!(!error.contains(WRONG_KEY), "{provider} error leaked key: {error}");
            let text = v.to_string();
            assert!(!text.contains(WRONG_KEY), "{provider} response leaked key: {text}");
            assert!(!error.contains("apikey=") || error.contains("apikey=****"), "{provider}: {error}");
            assert!(!error.contains("key=") || error.contains("key=****") || error.contains("key=***"), "{provider}: {error}");
            assert!(!error.contains("?"), "{provider} error contains query: {error}");
        }

        // Missing key: no request sent, ok=false with a hint.
        let (st, _) = req(&app, "PUT", "/api/config", br#"{"shodan_key":""}"#).await;
        assert_eq!(st, StatusCode::OK);
        let before = mock.request_count();
        let (st, v) = req(&app, "POST", "/api/config/providers/shodan/test", b"").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["ok"], false, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("未配置"), "{v}");
        assert_eq!(mock.request_count(), before, "unconfigured key must not send requests");

        // Unknown provider is rejected.
        let (st, v) = req(&app, "POST", "/api/config/providers/unknown/test", b"").await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
    }

    #[tokio::test]
    async fn project_env_settings_defaults_whitelist_validation_and_runtime_sync() {
        let dir = TempDir::new("cfg-project-env");
        let settings_path = dir.path().join("home").join("settings.json");
        let (app, state) = make_app_state(&dir, settings_path);

        let (st, cfg) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{cfg}");
        assert_eq!(cfg["project_env_enabled"], true);
        assert_eq!(cfg["project_env_image"], "oxsy-agent/project-env");
        assert_eq!(cfg["project_env_idle_minutes"], 30);
        assert_eq!(state.project_env.config_snapshot().enabled, true);
        assert_eq!(state.project_env.config_snapshot().idle_minutes, 30);

        let patch = json!({
            "project_env_enabled": false,
            "project_env_image": "busybox:latest",
            "project_env_idle_minutes": 0
        });
        let (st, updated) = req(
            &app,
            "PUT",
            "/api/config",
            serde_json::to_string(&patch).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{updated}");
        assert_eq!(updated["project_env_enabled"], false);
        assert_eq!(updated["project_env_image"], "busybox:latest");
        assert_eq!(updated["project_env_idle_minutes"], 0);
        let snapshot = state.config_snapshot();
        assert!(!snapshot.project_env_enabled);
        assert_eq!(snapshot.project_env_image, "busybox:latest");
        assert_eq!(snapshot.project_env_idle_minutes, 0);
        let manager_cfg = state.project_env.config_snapshot();
        assert!(!manager_cfg.enabled);
        assert_eq!(manager_cfg.image, "busybox:latest");
        assert_eq!(manager_cfg.idle_minutes, 0);

        let (st, roundtrip) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{roundtrip}");
        assert_eq!(roundtrip["project_env_enabled"], false);
        assert_eq!(roundtrip["project_env_image"], "busybox:latest");
        assert_eq!(roundtrip["project_env_idle_minutes"], 0);

        for bad in [
            json!({"project_env_enabled": "yes"}),
            json!({"project_env_image": ""}),
            json!({"project_env_image": "bad image"}),
            json!({"project_env_image": 12}),
            json!({"project_env_idle_minutes": -1}),
            json!({"project_env_idle_minutes": 1.5}),
            json!({"project_env_idle_minutes": "30"}),
        ] {
            let (st, err) = req(
                &app,
                "PUT",
                "/api/config",
                serde_json::to_string(&bad).unwrap().as_bytes(),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {err}");
        }
        // Environment overrides are understood by the effective-config layer.
        let cfg = Config::default();
        let env_map = env_settings_map(|name| match name {
            "OXSY_PROJECT_ENV_ENABLED" => Some("0".to_string()),
            "OXSY_PROJECT_ENV_IMAGE" => Some("custom/image:v1".to_string()),
            "OXSY_PROJECT_ENV_IDLE_MINUTES" => Some("7".to_string()),
            _ => None,
        });
        let mut resolved = cfg;
        apply_settings_map_to_config(&mut resolved, &env_map);
        assert!(!resolved.project_env_enabled);
        assert_eq!(resolved.project_env_image, "custom/image:v1");
        assert_eq!(resolved.project_env_idle_minutes, 7);
    }

    #[tokio::test]
    async fn hot_settings_apply_to_browser_pool_without_restart_and_only_headless_is_flagged() {
        let dir = TempDir::new("cfg-hot-browser");
        let settings_path = dir.path().join("home").join("settings.json");
        let (app, state) = make_app_state(&dir, settings_path.clone());
        assert!(state.browser_pool.policy_config().block_private);
        assert!(state.browser_pool.headless());

        // The seven previously restart-required settings no longer appear in restart_required.
        let patch = json!({
            "max_tokens": 2048,
            "llm_max_retries": 2,
            "llm_retry_base_ms": 100,
            "llm_retry_max_ms": 1000,
            "llm_fallback_models": ["backup-model"],
            "browser_idle_timeout_ms": 1234,
            "browser_block_private": false,
        });
        let (st, v) = req(&app, "PUT", "/api/config", &serde_json::to_vec(&patch).unwrap()).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert!(v.get("restart_required").is_none(), "{v}");
        assert_eq!(v["runtime_updated"], true);
        // Browser pool picks up the live settings immediately.
        assert!(!state.browser_pool.policy_config().block_private);
        assert_eq!(state.browser_pool.idle_timeout_ms(), 1234);
        assert!(state.browser_pool.headless());
        let snapshot = state.config_snapshot();
        assert_eq!(snapshot.max_tokens, 2048);
        assert_eq!(snapshot.llm_max_retries, 2);
        assert_eq!(snapshot.llm_retry_base_ms, 100);
        assert_eq!(snapshot.llm_retry_max_ms, 1000);
        assert_eq!(snapshot.llm_fallback_models, vec!["backup-model".to_string()]);

        // browser_headless remains the only restart_required key (new instances only).
        let (st, v) = req(&app, "PUT", "/api/config", br#"{"browser_headless":false}"#).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["restart_required"], json!(["browser_headless"]));
        assert!(!state.browser_pool.headless());
    }

    #[test]
    fn settings_errors_do_not_leak_full_filesystem_paths() {
        let dir = TempDir::new("cfg-error-path");
        let secret_dir = dir.path().join("very-secret-server-dir");
        std::fs::create_dir_all(&secret_dir).unwrap();
        let settings_path = secret_dir.join("settings.json");
        let base = base_config(&dir);
        let secret_path = secret_dir.to_string_lossy().into_owned();

        // Invalid JSON parse error.
        std::fs::write(&settings_path, "{not json").unwrap();
        let err = effective_config(&base, &settings_path).expect_err("invalid JSON must fail");
        assert!(err.contains("settings.json"), "{err}");
        assert!(!err.contains(&secret_path), "{err}");
        assert!(!err.contains("very-secret-server-dir"), "{err}");

        // Read error (settings.json is a directory -> read_to_string fails).
        std::fs::remove_file(&settings_path).unwrap();
        std::fs::create_dir_all(&settings_path).unwrap();
        let err = effective_config(&base, &settings_path).expect_err("read error must fail");
        assert!(err.contains("settings.json"), "{err}");
        assert!(!err.contains(&secret_path), "{err}");
        std::fs::remove_dir_all(&settings_path).unwrap();

        // Non-object root error.
        std::fs::write(&settings_path, "[1,2,3]").unwrap();
        let err = effective_config(&base, &settings_path).expect_err("non-object root must fail");
        assert!(err.contains("settings.json"), "{err}");
        assert!(!err.contains(&secret_path), "{err}");

        // Write error (parent path is a regular file).
        let blocker = secret_dir.join("not-a-directory");
        std::fs::write(&blocker, "x").unwrap();
        let write_path = blocker.join("settings.json");
        let patch: Map<String, Value> = serde_json::from_value(json!({"max_turns": 5})).unwrap();
        let err = write_user_settings(&write_path, &patch).expect_err("write must fail");
        assert!(err.contains("settings.json"), "{err}");
        assert!(!err.contains(&secret_path), "{err}");
        assert!(!err.contains("not-a-directory"), "{err}");

        // ConfigError sanitizer keeps the file name only.
        let config_err = crate::config::ConfigError::Parse {
            path: secret_dir.join("settings.json"),
            message: "boom".into(),
        };
        let rendered = sanitize_config_error(&config_err);
        assert!(rendered.contains("settings.json"), "{rendered}");
        assert!(!rendered.contains(&secret_path), "{rendered}");
        let io_err = crate::config::ConfigError::Io {
            path: secret_dir.join("settings.json"),
            source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        };
        let rendered = sanitize_config_error(&io_err);
        assert!(rendered.contains("settings.json"), "{rendered}");
        assert!(!rendered.contains(&secret_path), "{rendered}");
    }

    #[tokio::test]
    async fn risk_gate_config_api_get_put_validation_and_env_precedence() {
        let _default_guard = RiskGateDefaultGuard::new();
        let dir = TempDir::new("cfg-risk-gate");
        let settings_path = dir.path().join("home").join("settings.json");
        let (app, state) = make_app_state(&dir, settings_path.clone());

        let (st, v) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(
            v["risk_gate"],
            json!({"enabled": true, "level": "high_and_medium", "exempt_paths": []})
        );

        let patch = json!({
            "risk_gate": {
                "enabled": false,
                "level": "high",
                "exempt_paths": ["/tmp/scratch", "/var/tmp/"]
            }
        });
        let (st, pv) = req(
            &app,
            "PUT",
            "/api/config",
            serde_json::to_string(&patch).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{pv}");
        assert_eq!(pv["saved"], true);
        assert_eq!(pv["runtime_updated"], true);
        assert!(
            pv.get("restart_required").is_none(),
            "risk_gate must not require restart: {pv}"
        );
        assert_eq!(
            pv["risk_gate"],
            json!({"enabled": false, "level": "high", "exempt_paths": ["/tmp/scratch/", "/var/tmp/"]})
        );
        let (st, gv) = req(&app, "GET", "/api/config", b"").await;
        assert_eq!(st, StatusCode::OK, "{gv}");
        assert_eq!(gv["risk_gate"], pv["risk_gate"]);
        assert_eq!(
            state.config_snapshot().risk_gate,
            RiskGateSettings {
                enabled: false,
                level: RiskGateLevel::High,
                exempt_paths: vec!["/tmp/scratch/".into(), "/var/tmp/".into()],
            }
        );

        let after = std::fs::read_to_string(&settings_path).unwrap();
        for bad in [
            json!({"risk_gate": {"enabled": true, "level": "high_and_medium", "exempt_paths": ["relative/path"]}}),
            json!({"risk_gate": {"enabled": true, "level": "not_a_level", "exempt_paths": []}}),
            json!({"risk_gate": "not-an-object"}),
            json!({"risk_gate": {"enabled": "yes"}}),
        ] {
            let (st, ev) = req(
                &app,
                "PUT",
                "/api/config",
                serde_json::to_string(&bad).unwrap().as_bytes(),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "should reject {bad}: {ev}");
            if bad["risk_gate"]["exempt_paths"][0] == "relative/path" {
                assert!(
                    ev["error"]
                        .as_str()
                        .is_some_and(|e| e.contains("免确认路径必须是绝对路径")),
                    "{ev}"
                );
            }
            assert_eq!(std::fs::read_to_string(&settings_path).unwrap(), after);
        }

        // Environment variables override the saved settings for all three gate fields.
        let base = state.config_snapshot();
        let env_cfg = effective_config_with_env(&base, &settings_path, |name| match name {
            "OXSY_RISK_GATE" => Some("true".to_string()),
            "OXSY_RISK_GATE_LEVEL" => Some("all_writes".to_string()),
            "OXSY_RISK_GATE_EXEMPT_PATHS" => Some("/tmp/env-a:/tmp/env-b".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            env_cfg.risk_gate,
            RiskGateSettings {
                enabled: true,
                level: RiskGateLevel::AllWrites,
                exempt_paths: vec!["/tmp/env-a/".into(), "/tmp/env-b/".into()],
            }
        );
        let env_map = env_settings_map(|name| match name {
            "OXSY_RISK_GATE" => Some("false".to_string()),
            "OXSY_RISK_GATE_LEVEL" => Some("high".to_string()),
            _ => None,
        });
        assert_eq!(env_map["risk_gate"]["enabled"], false);
        assert_eq!(env_map["risk_gate"]["level"], "high");

        // Removing the saved block restores defaults instead of keeping the previous runtime value.
        std::fs::write(&settings_path, b"{}").unwrap();
        let cleared = effective_config_with_env(&base, &settings_path, |_| None).unwrap();
        assert_eq!(cleared.risk_gate, RiskGateSettings::default());
    }

    #[tokio::test]
    async fn put_config_risk_gate_hot_applies_to_existing_context_without_mode_change() {
        let _default_guard = RiskGateDefaultGuard::new();
        let dir = TempDir::new("cfg-risk-hot");
        let settings_path = dir.path().join("home").join("settings.json");
        let cfg = base_config(&dir);
        crate::permissions::set_default_risk_gate(cfg.risk_gate.clone());
        let primary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let state = Arc::new(WebState::new(
            cfg.clone(),
            Arc::clone(&primary),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        ));
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));
        let slot = state.slot("cfg-risk-hot-session");
        let ctx = super::super::runner::build_context(&state, "cfg-risk-hot-session", &slot).unwrap();
        assert_eq!(ctx.permissions.risk_gate(), &cfg.risk_gate);
        assert_eq!(ctx.permissions.mode(), cfg.permission_mode);
        *slot.ctx.lock().await = Some(ctx);

        // Change only risk_gate (permission_mode stays untouched).
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            br#"{"risk_gate":{"enabled":true,"level":"high","exempt_paths":["/tmp/ok/"]}}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["runtime_updated"], true, "{v}");
        assert_eq!(v["risk_gate"]["level"], "high");
        assert_eq!(v["risk_gate"]["exempt_paths"], json!(["/tmp/ok/"]));
        assert!(v.get("restart_required").is_none(), "{v}");

        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().expect("existing context");
        assert_eq!(ctx.permissions.risk_gate().level, RiskGateLevel::High);
        assert_eq!(ctx.permissions.risk_gate().exempt_paths, vec!["/tmp/ok/".to_string()]);
        assert_eq!(
            ctx.permissions.mode(),
            cfg.permission_mode,
            "permission mode must stay unchanged"
        );
        assert_eq!(
            crate::permissions::default_risk_gate().level,
            RiskGateLevel::High,
            "new sessions / sub-agents see the saved gate through the process default"
        );
    }

    #[tokio::test]
    async fn put_config_rollback_restores_default_risk_gate() {
        let _default_guard = RiskGateDefaultGuard::new();
        let dir = TempDir::new("cfg-risk-rollback");
        let settings_path = dir.path().join("home").join("settings.json");
        let before_gate = RiskGateSettings {
            enabled: false,
            level: RiskGateLevel::High,
            exempt_paths: vec!["/old/".into()],
        };
        let mut cfg = base_config(&dir);
        cfg.risk_gate = before_gate.clone();
        crate::permissions::set_default_risk_gate(before_gate.clone());
        let primary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let secondary: Arc<dyn LlmProvider> = Arc::new(ScriptedProvider::new(vec![]));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_factory = Arc::clone(&calls);
        let secondary_for_factory = Arc::clone(&secondary);
        let factory: LlmFactory = Arc::new(move |model: &str| {
            let call = calls_for_factory.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if call == 0 {
                Ok(Arc::clone(&secondary_for_factory))
            } else {
                Err(LlmError::new(format!("boom for {model}")))
            }
        });
        let state = Arc::new(
            WebState::new(
                cfg,
                Arc::clone(&primary),
                Arc::new(ToolRegistry::new()),
                Arc::new(McpManager::empty()),
                None,
            )
            .with_llm_factory(factory),
        );
        let app = router_with_path(settings_path.clone()).with_state(Arc::clone(&state));
        let slot = state.slot("cfg-risk-rollback-session");
        let ctx = super::super::runner::build_context(&state, "cfg-risk-rollback-session", &slot).unwrap();
        *slot.ctx.lock().await = Some(ctx);

        let patch = json!({
            "model": "flaky-model",
            "risk_gate": {"enabled": true, "level": "all_writes", "exempt_paths": []}
        });
        let (st, v) = req(
            &app,
            "PUT",
            "/api/config",
            serde_json::to_string(&patch).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert!(!settings_path.exists(), "rolled back PUT must not write settings");
        assert_eq!(state.config_snapshot().risk_gate, before_gate);
        assert_eq!(crate::permissions::default_risk_gate(), before_gate);
        let guard = slot.ctx.lock().await;
        let ctx = guard.as_ref().unwrap();
        assert_eq!(ctx.permissions.risk_gate(), &before_gate);
    }
}
