//! Configuration loading and merging.
//!
//! Sources (lowest to highest precedence):
//! 1. Built-in defaults
//! 2. `~/.0xsy/settings.json` (user settings)
//! 3. `<cwd>/.0xsy/settings.json` (project settings)
//! 4. Environment variables (`OXSY_*`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`)
//!
//! CLI flags are applied on top of the loaded [`Config`] by `main`.
//!
//! Credentials and endpoints have **no defaults**: `base_url` and `api_key` are only
//! populated from the environment, never hard-coded.

use crate::engagement::EngagementMode;
use crate::hooks::HookSettings;
use crate::mcp::config::McpServerConfig;
use crate::permissions::{PermissionMode, PermissionSettings};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Default search routing mode (`failover` or `merge`).
pub const DEFAULT_SEARCH_MODE: &str = "failover";
/// Default number of sources queried concurrently in `merge` mode.
pub const DEFAULT_SEARCH_MERGE_SOURCES: usize = 2;
/// Overall search budget in milliseconds across sources.
pub const DEFAULT_SEARCH_TIMEOUT_MS: u64 = 20_000;
/// Default maximum characters returned per `web_fetch` call.
pub const DEFAULT_FETCH_MAX_CHARS: usize = 12_000;
/// Default page cache TTL in seconds for `web_fetch`.
pub const DEFAULT_FETCH_CACHE_TTL_SECS: u64 = 600;
/// Enable browser-render fallback for `web_fetch`.
pub const DEFAULT_FETCH_BROWSER_FALLBACK: bool = true;
/// Enable remote reader fallback (jina) for `web_fetch`.
pub const DEFAULT_FETCH_REMOTE_FALLBACK: bool = true;
/// Default retention period (days) for the log center.
pub const DEFAULT_LOG_RETENTION_DAYS: u32 = 30;
/// Enable per-project container environments by default.
pub const DEFAULT_PROJECT_ENV_ENABLED: bool = true;
/// Default base image for per-project containers.
pub const DEFAULT_PROJECT_ENV_IMAGE: &str = "oxsy-agent/project-env";
/// Default idle minutes before a project container is auto-paused (0 disables).
pub const DEFAULT_PROJECT_ENV_IDLE_MINUTES: u64 = 30;
/// Default 0xSY Recon base URL used by the asset/scope sync API.
pub const DEFAULT_RECON_BASE_URL: &str = "http://127.0.0.1:18090";

/// Default reasoning effort (overridable through settings or `OXSY_REASONING_EFFORT`).
pub const DEFAULT_REASONING_EFFORT: &str = "none";
/// Accepted reasoning effort levels (`none` disables thinking entirely).
pub const REASONING_EFFORT_VALUES: &[&str] = &["none", "low", "medium", "high", "xhigh", "max"];
/// Default model id (overridable through `OXSY_MODEL`, settings, or `--model`).
pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
pub const DEFAULT_MAX_TURNS: u32 = 50;
pub const DEFAULT_BASH_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_MAX_RESULT_SIZE_CHARS: usize = 30_000;
pub const DEFAULT_MAX_TOKENS: i64 = 16_000;
/// Summarize the conversation automatically when it approaches the context limit.
pub const DEFAULT_AUTO_COMPACT: bool = true;
/// Clear the content of old tool results before each request (no API call). Disabled by
/// default: Claude Code external builds keep local tool results and let autocompact own
/// context pressure, because clearing old tool results mid-session mutates the history prefix
/// and destroys the prompt cache. When enabled it only runs near the autocompact threshold.
pub const DEFAULT_MICROCOMPACT: bool = false;
/// Token threshold above which autocompact runs (flat fallback for models with no
/// `context_window` metadata; catalog models use a model-relative threshold derived from
/// [`SUMMARY_OUTPUT_RESERVE_TOKENS`] and [`AUTOCOMPACT_BUFFER_TOKENS`]).
pub const DEFAULT_AUTO_COMPACT_THRESHOLD_TOKENS: usize = 150_000;
/// Output tokens reserved for the summarizer when deriving a model-relative autocompact
/// threshold (mirrors Claude Code's `MAX_OUTPUT_TOKENS_FOR_SUMMARY`).
pub const SUMMARY_OUTPUT_RESERVE_TOKENS: usize = 20_000;
/// Safety buffer subtracted from the effective context window when deriving a model-relative
/// autocompact threshold (mirrors Claude Code's `AUTOCOMPACT_BUFFER_TOKENS`).
pub const AUTOCOMPACT_BUFFER_TOKENS: usize = 13_000;
/// How many of the most recent tool results microcompact keeps intact (default 5, matching
/// Claude Code / ZCode).
pub const DEFAULT_MICROCOMPACT_KEEP_TOOL_RESULTS: usize = 5;
/// Character budget for the available-skills listing injected into the system prompt
/// (overridable through settings or `OXSY_SKILL_LISTING_BUDGET`).
pub const DEFAULT_SKILL_LISTING_CHAR_BUDGET: usize = 8000;
/// Automatically extract durable facts into project memory after successful main turns
/// (settings default true; environment `OXSY_MEMORY_AUTO_EXTRACT`).
pub const DEFAULT_MEMORY_AUTO_EXTRACT: bool = true;
/// Automatically consolidate project memory when it grows and the interval elapsed
/// (settings default true; environment `OXSY_MEMORY_AUTO_CONSOLIDATE`).
pub const DEFAULT_MEMORY_AUTO_CONSOLIDATE: bool = true;
/// Maximum time the main agent loop waits for running background tasks before it ends its
/// turn (overridable through settings or `OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS`).
pub const DEFAULT_ASYNC_TASK_WAIT_TIMEOUT_MS: u64 = 600_000;
/// Launch subagents in the background by default when the `agent` call does not pass an
/// explicit `run_in_background` (overridable through settings or
/// `OXSY_AGENT_BACKGROUND_DEFAULT`).
pub const DEFAULT_AGENT_BACKGROUND_DEFAULT: bool = true;
/// Wait for background tasks at `end_turn` and inject their notifications before finishing
/// the run (overridable through settings or `OXSY_WAIT_BACKGROUND_ON_END`; web sessions force
/// this to `false` so the session supervisor auto-continues on task completion instead).
pub const DEFAULT_WAIT_BACKGROUND_ON_END: bool = true;
/// Default maximum number of model turns for a subagent when neither the `agent` tool
/// parameter nor the agent definition's frontmatter sets one (overridable through settings or
/// `OXSY_SUBAGENT_MAX_TURNS`).
pub const DEFAULT_SUBAGENT_MAX_TURNS: u32 = 50;
/// Maximum accepted `subagent_max_turns` (settings / `OXSY_SUBAGENT_MAX_TURNS` / the
/// `agent` tool's `max_turns` parameter).
pub const MAX_SUBAGENT_MAX_TURNS: u32 = 500;
/// Default number of LLM request retries after the first failed attempt (`0` disables
/// retries; overridable through settings or `OXSY_LLM_MAX_RETRIES`).
pub const DEFAULT_LLM_MAX_RETRIES: usize = 4;
/// Upper bound accepted for `llm_max_retries` (settings / `OXSY_LLM_MAX_RETRIES`).
pub const MAX_LLM_MAX_RETRIES: usize = 20;
/// Minimum accepted `max_result_size_chars` (settings / `OXSY_MAX_RESULT_CHARS`).
pub const MIN_MAX_RESULT_SIZE_CHARS: usize = 1_000;
/// Minimum accepted `auto_compact_threshold_tokens` (settings / `OXSY_AUTO_COMPACT_THRESHOLD`).
pub const MIN_AUTO_COMPACT_THRESHOLD_TOKENS: usize = 1_000;
/// Base exponential backoff delay in milliseconds before the first retry.
pub const DEFAULT_LLM_RETRY_BASE_MS: u64 = 500;
/// Maximum exponential backoff delay in milliseconds (before jitter).
pub const DEFAULT_LLM_RETRY_MAX_MS: u64 = 15_000;
/// Whether to retry a stream that broke after already emitting text/thinking deltas.
pub const DEFAULT_LLM_RETRY_MID_STREAM: bool = false;
/// Default per-request timeout for MCP servers (overridable through settings or
/// `OXSY_MCP_TIMEOUT_MS`).
pub const DEFAULT_MCP_TIMEOUT_MS: u64 = 30_000;
/// How many of the most recent persisted tool-output files are kept at startup (0 disables
/// cleanup; overridable through settings or `OXSY_TOOL_OUTPUT_KEEP`).
pub const DEFAULT_TOOL_OUTPUT_KEEP_FILES: usize = 200;
/// Enable the native `browser` tool (`OXSY_BROWSER_ENABLED`, default true).
pub const DEFAULT_BROWSER_ENABLED: bool = true;
/// Run the browser sidecar Chrome headless by default (`OXSY_BROWSER_HEADLESS`, default true).
pub const DEFAULT_BROWSER_HEADLESS: bool = true;
/// Per-action timeout in milliseconds for `browser` tool sidecar calls (45s).
pub const DEFAULT_BROWSER_TIMEOUT_MS: u64 = 45_000;
/// Timeout in milliseconds for sidecar launch + `start` (90s; defaults to 2x action timeout).
pub const DEFAULT_BROWSER_START_TIMEOUT_MS: u64 = 90_000;
/// Capture browser traffic into the web `TrafficStore` (`OXSY_TRAFFIC_ENABLED`, default true).
pub const DEFAULT_TRAFFIC_ENABLED: bool = true;
/// Default traffic ring buffer capacity (`OXSY_TRAFFIC_MAX_ENTRIES`, default 2000).
pub const DEFAULT_TRAFFIC_MAX_ENTRIES: usize = 2_000;
/// Default per-body byte cap (`OXSY_TRAFFIC_MAX_BODY_BYTES`, default 256 KiB).
pub const DEFAULT_TRAFFIC_MAX_BODY_BYTES: usize = 262_144;
/// Default per-body byte cap for JavaScript / Script responses (`OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES`, default 5 MiB).
pub const DEFAULT_TRAFFIC_SCRIPT_MAX_BODY_BYTES: usize = 5 * 1024 * 1024;
/// Block private/loopback IP ranges by default (SSRF protection; metadata 169.254/16 is always
/// blocked regardless of this flag).
pub const DEFAULT_BROWSER_BLOCK_PRIVATE: bool = true;
/// Idle timeout for browser pool instances in ms (`0` disables idle eviction; default 10 min).
pub const DEFAULT_BROWSER_IDLE_TIMEOUT_MS: u64 = 600_000;
/// Persist captured traffic to `<oxsy_home>/traffic/traffic.jsonl` (`OXSY_TRAFFIC_PERSIST`).
pub const DEFAULT_TRAFFIC_PERSIST: bool = true;
/// Max tabs per browser sidecar instance (`OXSY_BROWSER_MAX_TABS`, default 16).
pub const DEFAULT_BROWSER_MAX_TABS: u32 = 16;
/// Max browser pool instances per process (`OXSY_BROWSER_MAX_INSTANCES`, default 8).
pub const DEFAULT_BROWSER_MAX_INSTANCES: usize = 8;

/// Per-provider credentials and endpoint overrides under `search.providers`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct SearchProviderFileSettings {
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub enabled: Option<bool>,
}

/// Nested `search` settings object in `settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct SearchFileSettings {
    pub priority: Option<Vec<String>>,
    pub disabled: Option<Vec<String>>,
    pub mode: Option<String>,
    pub merge_sources: Option<usize>,
    pub allow_free_fallback: Option<bool>,
    pub demote_hosts: Option<Vec<String>>,
    pub prefer_hosts: Option<Vec<String>>,
    pub use_default_demotions: Option<bool>,
    pub providers: Option<HashMap<String, SearchProviderFileSettings>>,
}

/// Nested `fetch` settings object in `settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct FetchFileSettings {
    pub max_chars: Option<usize>,
    pub cache_ttl_secs: Option<u64>,
    pub browser_fallback: Option<bool>,
    pub remote_fallback: Option<bool>,
}


/// Context-window metadata for one model id. Autocompact derives a model-relative threshold
/// from it (`context_window - min(max_output_tokens, 20_000) - 13_000`). Configured under
/// `model_limits` in `settings.json` for models whose gateway catalog entry lacks metadata;
/// catalog-discovered models are merged in at startup and settings overrides win.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModelLimits {
    #[serde(default)]
    pub context_window: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<usize>,
}

/// Merge one `model_limits` layer into `target` (for example a settings layer or the gateway
/// catalog). Later layers override earlier layers per model id; entries with an empty model
/// id or `context_window == 0` are ignored with a warning, and `max_output_tokens == Some(0)`
/// is normalized to `None`.
pub fn merge_model_limits(
    target: &mut HashMap<String, ModelLimits>,
    layer: &HashMap<String, ModelLimits>,
) {
    for (raw_id, limits) in layer {
        let id = raw_id.trim();
        if id.is_empty() {
            tracing::warn!("ignoring model_limits entry with an empty model id");
            continue;
        }
        if limits.context_window == 0 {
            tracing::warn!(model = %id, "ignoring model_limits entry with context_window == 0");
            continue;
        }
        let max_output_tokens = limits.max_output_tokens.filter(|tokens| *tokens > 0);
        target.insert(
            id.to_string(),
            ModelLimits { context_window: limits.context_window, max_output_tokens },
        );
    }
}

/// Optional settings read from a `settings.json` file. Unknown keys are ignored so that
/// later phases can add fields without breaking older binaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct FileSettings {
    pub model: Option<String>,
    /// LLM provider family override (`"openai"` or `"anthropic"`); the `openai/` model
    /// prefix still takes precedence. Resolved with normal user/project/env layering.
    pub provider: Option<String>,
    /// OpenAI-compatible endpoint base URL (settings `openai_base_url`; `OPENAI_BASE_URL` wins).
    /// Independent of the Anthropic `base_url` / `ANTHROPIC_BASE_URL` channel.
    pub openai_base_url: Option<String>,
    /// OpenAI API key (settings `openai_api_key`; `OPENAI_API_KEY` wins).
    /// Independent of the Anthropic `api_key` / `ANTHROPIC_API_KEY` channel.
    pub openai_api_key: Option<String>,
    /// Reasoning effort level (`none` / `low` / `medium` / `high` / `xhigh` / `max`).
    pub reasoning_effort: Option<String>,
    pub max_turns: Option<u32>,
    pub bash_timeout_ms: Option<u64>,
    pub max_result_size_chars: Option<usize>,
    pub max_tokens: Option<i64>,
    pub auto_compact: Option<bool>,
    pub microcompact: Option<bool>,
    pub auto_compact_threshold_tokens: Option<usize>,
    pub microcompact_keep_tool_results: Option<usize>,
    /// Per-model context-window overrides (`{ "vendor/model": { "context_window": 200000,
    /// "max_output_tokens": 8192 } }`); later layers override earlier layers per model id.
    pub model_limits: Option<HashMap<String, ModelLimits>>,
    /// Character budget for the available-skills listing (default 8000).
    pub skill_listing_char_budget: Option<usize>,
    /// Automatically extract durable project memories after successful main turns.
    pub memory_auto_extract: Option<bool>,
    /// Automatically consolidate project memories when they grow and the interval elapsed.
    pub memory_auto_consolidate: Option<bool>,
    /// Maximum time (ms) the main loop waits for background tasks before ending a turn.
    pub async_task_wait_timeout_ms: Option<u64>,
    /// Launch subagents in the background by default when `run_in_background` is omitted
    /// (default true).
    pub agent_background_default: Option<bool>,
    /// Wait for background tasks at `end_turn` before finishing a run (default true).
    pub wait_background_on_end: Option<bool>,
    /// Default maximum number of model turns for a subagent when its definition and the
    /// `agent` call do not set `max_turns` (default 50; range 1..=500;
    /// `OXSY_SUBAGENT_MAX_TURNS`).
    pub subagent_max_turns: Option<u32>,
    /// LLM retry attempts after a retryable failure (default 4; 0 = no retries).
    pub llm_max_retries: Option<usize>,
    /// Base exponential backoff delay in ms (default 500).
    pub llm_retry_base_ms: Option<u64>,
    /// Maximum exponential backoff delay in ms (default 15000).
    pub llm_retry_max_ms: Option<u64>,
    /// Fallback model chain tried in order after the current model's retries are exhausted.
    pub llm_fallback_models: Option<Vec<String>>,
    /// Retry a stream that already emitted text/thinking deltas (default false).
    pub llm_retry_mid_stream: Option<bool>,
    /// Permission mode (`default` / `acceptEdits` / `plan` / `bypassPermissions` / `dontAsk`).
    pub permission_mode: Option<PermissionMode>,
    /// Permission rule lists (`allow` / `ask` / `deny`).
    pub permissions: Option<PermissionSettings>,
    /// Dangerous-operation gate (`enabled`, `level`, `exempt_paths`); see
    /// `crate::tools::risk::RiskGateSettings`. Later layers override earlier ones whole.
    pub risk_gate: Option<crate::tools::risk::RiskGateSettings>,
    /// Tool hook commands (`PreToolUse` / `PostToolUse` / `PostToolUseFailure`).
    pub hooks: Option<HookSettings>,
    /// MCP servers keyed by server name (`{ "name": { "command": "...", "args": [...], ... } }`).
    pub mcp_servers: HashMap<String, McpServerConfig>,
    /// Per-request timeout (ms) for MCP servers.
    pub mcp_timeout_ms: Option<u64>,
    /// How many recent persisted tool-output files startup cleanup keeps (0 disables).
    pub tool_output_keep_files: Option<usize>,
    /// Directory for session transcripts / index / memory (default `~/.0xsy/sessions`).
    pub session_dir: Option<PathBuf>,
    /// Coordinator mode: the root agent only delegates to background workers (default false).
    pub coordinator_mode: Option<bool>,
    /// Default engagement mode for new sessions (`red_team` default; `src` for path-by-path
    /// security review). Per-session override via session creation API / CLI.
    pub engagement_mode: Option<EngagementMode>,
    /// Enable the native `browser` tool (default true; `OXSY_BROWSER_ENABLED`).
    pub browser_enabled: Option<bool>,
    /// Directory of the browser sidecar project (`oxsy_browser` + `.venv`; `OXSY_BROWSER_DIR`).
    pub browser_dir: Option<PathBuf>,
    /// Python interpreter for the browser sidecar (`OXSY_BROWSER_PYTHON`).
    pub browser_python: Option<PathBuf>,
    /// Run browser Chrome headless (default true; `OXSY_BROWSER_HEADLESS`).
    pub browser_headless: Option<bool>,
    /// Connect to an already-running Chrome at this CDP URL (`OXSY_BROWSER_CDP_URL`).
    pub browser_cdp_url: Option<String>,
    /// Per-action browser timeout in ms (default 45000; `OXSY_BROWSER_TIMEOUT_MS`).
    pub browser_timeout_ms: Option<u64>,
    /// Sidecar launch/`start` timeout in ms (default 90000; `OXSY_BROWSER_START_TIMEOUT_MS`).
    pub browser_start_timeout_ms: Option<u64>,
    /// Nested `browser` settings object (`{ "browser": { "enabled": ..., "dir": ... } }`).
    pub browser: Option<BrowserFileSettings>,
    /// Capture browser network traffic (default true; `OXSY_TRAFFIC_ENABLED`).
    pub traffic_enabled: Option<bool>,
    /// Traffic ring buffer capacity (default 2000; `OXSY_TRAFFIC_MAX_ENTRIES`).
    pub traffic_max_entries: Option<usize>,
    /// Traffic per-body byte cap (default 262144; `OXSY_TRAFFIC_MAX_BODY_BYTES`).
    pub traffic_max_body_bytes: Option<usize>,
    /// Script/JS response body byte cap (default 5 MiB; `OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES`).
    pub traffic_script_max_body_bytes: Option<usize>,
    /// Domain allowlist (`*.example.com`, ... or comma-separated string); `OXSY_BROWSER_ALLOW_DOMAINS`.
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub browser_allow_domains: Option<Vec<String>>,
    /// Domain denylist (takes precedence over allowlist); `OXSY_BROWSER_BLOCK_DOMAINS`.
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub browser_block_domains: Option<Vec<String>>,
    /// Block private/loopback IP ranges (`OXSY_BROWSER_BLOCK_PRIVATE`, default true).
    pub browser_block_private: Option<bool>,
    /// Explicitly allow cloud metadata endpoints (`OXSY_BROWSER_ALLOW_METADATA`, default false).
    pub browser_allow_metadata: Option<bool>,
    /// Idle timeout (ms) for pooled browser instances; `0` disables (`OXSY_BROWSER_IDLE_TIMEOUT_MS`).
    pub browser_idle_timeout_ms: Option<u64>,
    /// Max tabs in one browser instance (`OXSY_BROWSER_MAX_TABS`, default 16).
    pub browser_max_tabs: Option<u32>,
    /// Max simultaneous browser instances in the pool (`OXSY_BROWSER_MAX_INSTANCES`, default 8).
    pub browser_max_instances: Option<usize>,
    /// Persist traffic JSONL to disk (`OXSY_TRAFFIC_PERSIST`, default true).
    pub traffic_persist: Option<bool>,
    /// Enable automatic site/JS URL path roadmap indexing (`OXSY_SITEMAP_ENABLED`, default true).
    pub sitemap_enabled: Option<bool>,
    /// Persist sitemap metadata snapshots (`OXSY_SITEMAP_PERSIST`, default true).
    pub sitemap_persist: Option<bool>,
    /// Sensitive values injected into the sidecar (`type` with `secret`); env `OXSY_SECRET_<NAME>` wins.
    pub sensitive_data: Option<std::collections::BTreeMap<String, String>>,
    /// Nested `traffic` settings object (`{ "traffic": { "enabled": ..., "max_entries": ... } }`).
    pub traffic: Option<TrafficFileSettings>,
    /// Search provider priority order (`OXSY_SEARCH_PRIORITY`).
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub search_priority: Option<Vec<String>>,
    /// Disabled search provider ids (`OXSY_SEARCH_DISABLED`).
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub search_disabled: Option<Vec<String>>,
    pub search_mode: Option<String>,
    pub search_merge_sources: Option<usize>,
    pub search_allow_free_fallback: Option<bool>,
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub search_demote_hosts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub search_prefer_hosts: Option<Vec<String>>,
    pub search_use_default_demotions: Option<bool>,
    pub fetch_max_chars: Option<usize>,
    pub fetch_cache_ttl_secs: Option<u64>,
    pub fetch_browser_fallback: Option<bool>,
    pub fetch_remote_fallback: Option<bool>,
    pub search: Option<SearchFileSettings>,
    pub fetch: Option<FetchFileSettings>,
    /// 日志中心保留天数（正整数，默认 30）。
    pub log_retention_days: Option<u32>,
    /// 是否启用项目容器环境（默认 true）。
    pub project_env_enabled: Option<bool>,
    /// 项目容器基础镜像名（默认 `oxsy-agent/project-env`）。
    pub project_env_image: Option<String>,
    /// 项目容器空闲自动暂停分钟数（默认 30，0 表示不自动暂停）。
    pub project_env_idle_minutes: Option<u64>,
    /// 0xSY Recon 服务 base URL（默认 `http://127.0.0.1:18090`；`OXSY_RECON_URL` 覆盖）。
    pub recon_base_url: Option<String>,
}

/// Nested `browser` object accepted alongside the flat `browser_*` settings keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct BrowserFileSettings {
    pub enabled: Option<bool>,
    pub dir: Option<PathBuf>,
    pub python: Option<PathBuf>,
    pub headless: Option<bool>,
    pub cdp_url: Option<String>,
    pub timeout_ms: Option<u64>,
    pub start_timeout_ms: Option<u64>,
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub allow_domains: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_string_or_vec")]
    pub block_domains: Option<Vec<String>>,
    pub block_private: Option<bool>,
    pub idle_timeout_ms: Option<u64>,
    pub max_tabs: Option<u32>,
    pub max_instances: Option<usize>,
    pub sensitive_data: Option<std::collections::BTreeMap<String, String>>,
}

/// Nested `traffic` object accepted alongside the flat `traffic_*` settings keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct TrafficFileSettings {
    pub enabled: Option<bool>,
    pub max_entries: Option<usize>,
    pub max_body_bytes: Option<usize>,
    pub script_max_body_bytes: Option<usize>,
    pub persist: Option<bool>,
}

/// Effective runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub model: String,
    /// Resolved LLM provider family override (`"openai"` / `"anthropic"`), merged from
    /// settings layers and `OXSY_PROVIDER`. `None` keeps the historical routing rules
    /// (`openai/` model prefix, then env/settings, then Anthropic).
    pub provider: Option<String>,
    /// Normalized reasoning effort level (`none` disables thinking; default `"none"`).
    pub reasoning_effort: Option<String>,
    pub max_turns: u32,
    pub bash_timeout_ms: u64,
    pub max_result_size_chars: usize,
    pub max_tokens: i64,
    /// Whether autocompact may summarize the conversation near the context limit.
    pub auto_compact: bool,
    /// Whether old tool results are cleared before each request.
    pub microcompact: bool,
    /// Token threshold above which autocompact runs (flat fallback for models with no
    /// `context_window` metadata).
    pub auto_compact_threshold_tokens: usize,
    /// How many of the most recent tool results microcompact keeps intact.
    pub microcompact_keep_tool_results: usize,
    /// Per-model context-window metadata used to derive model-relative autocompact thresholds
    /// (merged from settings `model_limits` and the gateway catalog; settings win).
    pub model_limits: HashMap<String, ModelLimits>,
    /// Character budget for the available-skills listing in the system prompt.
    pub skill_listing_char_budget: usize,
    /// Automatically extract durable project memories after successful main turns.
    pub memory_auto_extract: bool,
    /// Automatically consolidate project memories when they grow and the interval elapsed.
    pub memory_auto_consolidate: bool,
    /// Maximum time (ms) the main loop waits for running background tasks at `end_turn`
    /// before it stops waiting (default 600_000).
    pub async_task_wait_timeout_ms: u64,
    /// Whether the `agent` tool launches subagents in the background by default when the
    /// call omits `run_in_background` (default true).
    pub agent_background_default: bool,
    /// Whether the main loop waits for background tasks at `end_turn` and injects their
    /// `<task-notification>` messages before finishing the run (default true).
    pub wait_background_on_end: bool,
    /// Default maximum number of model turns for a subagent when neither the definition's
    /// `max_turns` frontmatter nor the `agent` call's `max_turns` parameter sets one
    /// (default 50; range 1..=500).
    pub subagent_max_turns: u32,
    /// Number of LLM request retries after the first failed attempt (`0` disables retries).
    pub llm_max_retries: usize,
    /// Base exponential backoff delay in milliseconds (default 500).
    pub llm_retry_base_ms: u64,
    /// Maximum exponential backoff delay in milliseconds (default 15000).
    pub llm_retry_max_ms: u64,
    /// Fallback model chain tried in order after the current model's retries are exhausted.
    pub llm_fallback_models: Vec<String>,
    /// Retry a stream that broke after already emitting text/thinking deltas (default false).
    pub llm_retry_mid_stream: bool,
    /// How permission checks resolve calls that no rule or tool check decides
    /// (default: `bypassPermissions`).
    pub permission_mode: PermissionMode,
    /// Permission rules merged (unioned) from all settings layers.
    pub permissions: PermissionSettings,
    /// Dangerous-operation gate: prompts before delete / move / overwrite / disk / remote
    /// destruction / non-safe HTTP method replay in every mode including `bypassPermissions`
    /// (default enabled, `high_and_medium`). Deletes ignore `level`/`exempt_paths`;
    /// `enabled=false` turns the whole gate off.
    /// Env: `OXSY_RISK_GATE`, `OXSY_RISK_GATE_LEVEL`, `OXSY_RISK_GATE_EXEMPT_PATHS`.
    pub risk_gate: crate::tools::risk::RiskGateSettings,
    /// Tool hooks merged from all settings layers.
    pub hooks: HookSettings,
    /// Whether hooks run at all (`OXSY_HOOKS=0` disables them).
    pub hooks_enabled: bool,
    /// MCP servers merged from all settings layers (project overrides user by name).
    pub mcp_servers: HashMap<String, McpServerConfig>,
    /// Per-request timeout (ms) for MCP servers.
    pub mcp_timeout_ms: u64,
    /// How many recent persisted tool-output files startup cleanup keeps (default 200;
    /// 0 disables cleanup).
    pub tool_output_keep_files: usize,
    /// Directory for session transcripts / index / memory (`None` -> `~/.0xsy/sessions`).
    pub session_dir: Option<PathBuf>,
    /// Whether the root agent runs in coordinator mode (only delegates to background
    /// workers; `OXSY_COORDINATOR_MODE=1`, settings `coordinator_mode`, or `--coordinator`).
    pub coordinator_mode: bool,
    /// Default engagement workflow mode for new sessions (`red_team` default; `src` enables
    /// path-by-path coverage). `OXSY_ENGAGEMENT_MODE`, settings `engagement_mode`, or
    /// `--engagement-mode`.
    pub engagement_mode: EngagementMode,
    /// Whether the native `browser` tool and sidecar are enabled (default true).
    pub browser_enabled: bool,
    /// Explicit browser sidecar directory override (`None` -> auto-discover `<cwd>/browser`, etc.).
    pub browser_dir: Option<PathBuf>,
    /// Explicit Python interpreter override for the browser sidecar (`None` -> `<browser_dir>/.venv/bin/python`).
    pub browser_python: Option<PathBuf>,
    /// Whether the sidecar launches Chrome headless (default true).
    pub browser_headless: bool,
    /// Optional CDP URL of an already-running Chrome to attach to (passed to sidecar `start`).
    pub browser_cdp_url: Option<String>,
    /// Per-action timeout (ms) for browser sidecar `act` / `state` calls (default 45000).
    pub browser_timeout_ms: u64,
    /// Sidecar launch + `start` timeout (ms) (default 90000).
    pub browser_start_timeout_ms: u64,
    /// Whether browser traffic notifications are recorded in the web `TrafficStore` (default true).
    pub traffic_enabled: bool,
    /// Maximum number of traffic entries kept in memory (default 2000).
    pub traffic_max_entries: usize,
    /// Maximum bytes per request/response body stored before truncation (default 262144).
    pub traffic_max_body_bytes: usize,
    /// Maximum bytes stored for Script / JavaScript response bodies (default 5 MiB).
    pub traffic_script_max_body_bytes: usize,
    /// Whether automatic site/JS URL path roadmap indexing is enabled (default true).
    pub sitemap_enabled: bool,
    /// Whether sitemap metadata snapshots are persisted (default true).
    pub sitemap_persist: bool,
    /// Browser URL allowlist globs (empty = all domains allowed subject to other rules).
    pub browser_allow_domains: Vec<String>,
    /// Browser URL denylist globs (denylist wins over allowlist).
    pub browser_block_domains: Vec<String>,
    /// Block private/loopback IP ranges when not explicitly allowlisted (default true).
    pub browser_block_private: bool,
    /// Allow cloud metadata IPs/hostnames (`169.254.0.0/16`, `metadata.google.internal`) when true.
    pub browser_allow_metadata: bool,
    /// Idle timeout (ms) for pooled browser instances (default 600000; `0` disables).
    pub browser_idle_timeout_ms: u64,
    /// Max tabs per browser sidecar instance (passed to `start` `max_tabs`, default 16).
    pub browser_max_tabs: u32,
    /// Max browser instances in the pool before refusing new ones (default 8).
    pub browser_max_instances: usize,
    /// Persist traffic entries to JSONL (`<oxsy_home>/traffic/traffic.jsonl` by default).
    pub traffic_persist: bool,
    /// Sensitive key-value pairs passed to sidecar `start` (values are never logged).
    pub sensitive_data: std::collections::BTreeMap<String, String>,
    /// Gateway / API base URL. `None` lets the SDK use its own default.
    pub base_url: Option<String>,
    /// API key. `None` lets the SDK fall back to its own credential resolution.
    pub api_key: Option<String>,
    /// OpenAI-compatible endpoint base URL (`OPENAI_BASE_URL` or settings `openai_base_url`).
    /// Never derived from `base_url` / `ANTHROPIC_*`.
    pub openai_base_url: Option<String>,
    /// OpenAI API key (`OPENAI_API_KEY` or settings `openai_api_key`).
    /// Never derived from `api_key` / `ANTHROPIC_*`.
    pub openai_api_key: Option<String>,
    /// Working directory for the agent and its tools.
    pub cwd: PathBuf,
    /// Search provider routing order (empty = automatic tiered chain).
    pub search_priority: Vec<String>,
    pub search_disabled: Vec<String>,
    pub search_mode: String,
    pub search_merge_sources: usize,
    pub search_allow_free_fallback: bool,
    pub search_demote_hosts: Vec<String>,
    pub search_prefer_hosts: Vec<String>,
    pub search_use_default_demotions: bool,
    pub search_providers: HashMap<String, SearchProviderConfig>,
    pub fetch_max_chars: usize,
    pub fetch_cache_ttl_secs: u64,
    pub fetch_browser_fallback: bool,
    pub fetch_remote_fallback: bool,
    /// 日志中心保留天数（settings.json 的 `log_retention_days`，正整数，默认 30）。
    pub log_retention_days: u32,
    /// Whether per-project container environments are enabled (default true).
    pub project_env_enabled: bool,
    /// Base image for per-project containers (default `oxsy-agent/project-env`).
    pub project_env_image: String,
    /// Idle minutes before auto-pausing a project container (default 30; 0 disables).
    pub project_env_idle_minutes: u64,
    /// 0xSY Recon base URL for project/scope/asset sync (default `http://127.0.0.1:18090`;
    /// overridden by `OXSY_RECON_URL` or settings `recon_base_url`).
    pub recon_base_url: String,
}


/// Resolved per-provider search configuration (never printed wholesale with secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchProviderConfig {
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub enabled: bool,
}

impl Default for SearchProviderConfig {
    fn default() -> Self {
        Self { api_key: None, base_url: None, enabled: true }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            model: DEFAULT_MODEL.to_string(),
            provider: None,
            reasoning_effort: Some(DEFAULT_REASONING_EFFORT.to_string()),
            max_turns: DEFAULT_MAX_TURNS,
            bash_timeout_ms: DEFAULT_BASH_TIMEOUT_MS,
            max_result_size_chars: DEFAULT_MAX_RESULT_SIZE_CHARS,
            max_tokens: DEFAULT_MAX_TOKENS,
            auto_compact: DEFAULT_AUTO_COMPACT,
            microcompact: DEFAULT_MICROCOMPACT,
            auto_compact_threshold_tokens: DEFAULT_AUTO_COMPACT_THRESHOLD_TOKENS,
            microcompact_keep_tool_results: DEFAULT_MICROCOMPACT_KEEP_TOOL_RESULTS,
            model_limits: HashMap::new(),
            skill_listing_char_budget: DEFAULT_SKILL_LISTING_CHAR_BUDGET,
            // Programmatic `Config::default()` keeps background model calls opt-in; the
            // settings loader (`Config::resolve`) enables them by default.
            memory_auto_extract: false,
            memory_auto_consolidate: false,
            async_task_wait_timeout_ms: DEFAULT_ASYNC_TASK_WAIT_TIMEOUT_MS,
            agent_background_default: DEFAULT_AGENT_BACKGROUND_DEFAULT,
            wait_background_on_end: DEFAULT_WAIT_BACKGROUND_ON_END,
            subagent_max_turns: DEFAULT_SUBAGENT_MAX_TURNS,
            llm_max_retries: DEFAULT_LLM_MAX_RETRIES,
            llm_retry_base_ms: DEFAULT_LLM_RETRY_BASE_MS,
            llm_retry_max_ms: DEFAULT_LLM_RETRY_MAX_MS,
            llm_fallback_models: Vec::new(),
            llm_retry_mid_stream: DEFAULT_LLM_RETRY_MID_STREAM,
            permission_mode: PermissionMode::BypassPermissions,
            permissions: PermissionSettings::default(),
            risk_gate: crate::tools::risk::RiskGateSettings::default(),
            hooks: HookSettings::default(),
            hooks_enabled: true,
            mcp_servers: HashMap::new(),
            mcp_timeout_ms: DEFAULT_MCP_TIMEOUT_MS,
            tool_output_keep_files: DEFAULT_TOOL_OUTPUT_KEEP_FILES,
            session_dir: None,
            coordinator_mode: false,
            engagement_mode: EngagementMode::RedTeam,
            browser_enabled: DEFAULT_BROWSER_ENABLED,
            browser_dir: None,
            browser_python: None,
            browser_headless: DEFAULT_BROWSER_HEADLESS,
            browser_cdp_url: None,
            browser_timeout_ms: DEFAULT_BROWSER_TIMEOUT_MS,
            browser_start_timeout_ms: DEFAULT_BROWSER_START_TIMEOUT_MS,
            traffic_enabled: DEFAULT_TRAFFIC_ENABLED,
            traffic_max_entries: DEFAULT_TRAFFIC_MAX_ENTRIES,
            traffic_max_body_bytes: DEFAULT_TRAFFIC_MAX_BODY_BYTES,
            traffic_script_max_body_bytes: DEFAULT_TRAFFIC_SCRIPT_MAX_BODY_BYTES,
            sitemap_enabled: true,
            sitemap_persist: true,
            browser_allow_domains: Vec::new(),
            browser_block_domains: Vec::new(),
            browser_block_private: DEFAULT_BROWSER_BLOCK_PRIVATE,
            browser_allow_metadata: false,
            browser_idle_timeout_ms: DEFAULT_BROWSER_IDLE_TIMEOUT_MS,
            browser_max_tabs: DEFAULT_BROWSER_MAX_TABS,
            browser_max_instances: DEFAULT_BROWSER_MAX_INSTANCES,
            traffic_persist: DEFAULT_TRAFFIC_PERSIST,
            sensitive_data: std::collections::BTreeMap::new(),
            search_priority: Vec::new(),
            search_disabled: Vec::new(),
            search_mode: DEFAULT_SEARCH_MODE.to_string(),
            search_merge_sources: DEFAULT_SEARCH_MERGE_SOURCES,
            search_allow_free_fallback: true,
            search_demote_hosts: Vec::new(),
            search_prefer_hosts: Vec::new(),
            search_use_default_demotions: true,
            search_providers: HashMap::new(),
            fetch_max_chars: DEFAULT_FETCH_MAX_CHARS,
            fetch_cache_ttl_secs: DEFAULT_FETCH_CACHE_TTL_SECS,
            fetch_browser_fallback: DEFAULT_FETCH_BROWSER_FALLBACK,
            fetch_remote_fallback: DEFAULT_FETCH_REMOTE_FALLBACK,
            log_retention_days: DEFAULT_LOG_RETENTION_DAYS,
            project_env_enabled: DEFAULT_PROJECT_ENV_ENABLED,
            project_env_image: DEFAULT_PROJECT_ENV_IMAGE.to_string(),
            project_env_idle_minutes: DEFAULT_PROJECT_ENV_IDLE_MINUTES,
            recon_base_url: DEFAULT_RECON_BASE_URL.to_string(),
            base_url: None,
            api_key: None,
            openai_base_url: None,
            openai_api_key: None,
            cwd: PathBuf::from("."),
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io { path: PathBuf, source: std::io::Error },
    Parse { path: PathBuf, message: String },
    InvalidEnv { name: &'static str, value: String, expected: &'static str },
    InvalidSetting { key: &'static str, value: String, expected: &'static str },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io { path, source } => {
                write!(f, "cannot read settings file {}: {source}", path.display())
            }
            ConfigError::Parse { path, message } => {
                write!(f, "invalid settings file {}: {message}", path.display())
            }
            ConfigError::InvalidEnv { name, value, expected } => {
                if *name == "OXSY_RECON_URL" {
                    write!(f, "invalid value for {name} (expected {expected})")
                } else {
                    write!(f, "invalid value for {name}: {value:?} (expected {expected})")
                }
            }
            ConfigError::InvalidSetting { key, value, expected } => {
                if *key == "recon_base_url" {
                    write!(f, "invalid value for {key} (expected {expected})")
                } else {
                    write!(f, "invalid value for {key}: {value:?} (expected {expected})")
                }
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Normalize a reasoning effort string to its canonical lowercase value, or `None` when it is
/// not one of [`REASONING_EFFORT_VALUES`].
pub fn normalize_reasoning_effort(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Some("none"),
        "low" => Some("low"),
        "medium" => Some("medium"),
        "high" => Some("high"),
        "xhigh" => Some("xhigh"),
        "max" => Some("max"),
        _ => None,
    }
}

/// Home directory used for `~/.0xsy` (`HOME` on Unix, `USERPROFILE` on Windows).
pub fn home_dir() -> Option<PathBuf> {
    env_non_blank("HOME")
        .or_else(|| env_non_blank("USERPROFILE"))
        .map(PathBuf::from)
}

/// `~/.0xsy` if a home directory can be determined. `OXSY_HOME` (when non-blank) replaces
/// the default `$HOME/.0xsy` location, which keeps tests and isolated runs away from the
/// real home directory.
pub fn oxsy_home_dir() -> Option<PathBuf> {
    oxsy_home_from(&env_non_blank("OXSY_HOME"), home_dir())
}

/// Pure logic behind [`oxsy_home_dir`]: `OXSY_HOME` wins, then `$HOME/.0xsy`.
fn oxsy_home_from(oxsy_home: &Option<String>, home: Option<PathBuf>) -> Option<PathBuf> {
    match oxsy_home {
        Some(dir) => Some(PathBuf::from(dir)),
        None => home.map(|h| h.join(".0xsy")),
    }
}

/// Directory where full bash outputs are persisted (`~/.0xsy/tool-output`).
pub fn tool_output_dir() -> PathBuf {
    match oxsy_home_dir() {
        Some(home) => home.join("tool-output"),
        None => std::env::temp_dir().join("oxsy-tool-output"),
    }
}

/// Environment variable name of the LLM fallback model chain (comma-separated).
pub fn llm_fallback_models_env_name() -> &'static str {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| format!("OXSY_LLM_{}_MODELS", "FALLBACK"))
}

/// Load an optional settings file. A missing file yields `Ok(None)`; an unreadable or
/// malformed file is a hard error so misconfiguration is never silently ignored.
pub fn read_settings_file(path: &Path) -> Result<Option<FileSettings>, ConfigError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(ConfigError::Io { path: path.to_path_buf(), source }),
    };
    if text.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|err| ConfigError::Parse { path: path.to_path_buf(), message: err.to_string() })
}

impl Config {
    /// Load the configuration for `cwd` from settings files and process environment variables.
    pub fn load(cwd: &Path) -> Result<Self, ConfigError> {
        let user = match oxsy_home_dir() {
            Some(home) => read_settings_file(&home.join("settings.json"))?,
            None => None,
        };
        let project = read_settings_file(&cwd.join(".0xsy").join("settings.json"))?;
        Self::resolve(cwd, user.as_ref(), project.as_ref(), |name| std::env::var(name).ok())
    }

    /// Pure merge logic, separated from file and process-environment access so it can be tested.
    pub fn resolve<F>(
        cwd: &Path,
        user: Option<&FileSettings>,
        project: Option<&FileSettings>,
        env: F,
    ) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Config {
            cwd: cwd.to_path_buf(),
            memory_auto_extract: DEFAULT_MEMORY_AUTO_EXTRACT,
            memory_auto_consolidate: DEFAULT_MEMORY_AUTO_CONSOLIDATE,
            ..Config::default()
        };

        for layer in [user, project].into_iter().flatten() {
            if let Some(url) = &layer.openai_base_url {
                let trimmed = url.trim();
                if !trimmed.is_empty() {
                    cfg.openai_base_url = Some(trimmed.to_string());
                }
            }
            if let Some(key) = &layer.openai_api_key {
                let trimmed = key.trim();
                if !trimmed.is_empty() {
                    cfg.openai_api_key = Some(trimmed.to_string());
                }
            }
            if let Some(nested) = &layer.search {
                if let Some(v) = &nested.priority {
                    cfg.search_priority = v.clone();
                }
                if let Some(v) = &nested.disabled {
                    cfg.search_disabled = v.clone();
                }
                if let Some(v) = &nested.mode {
                    let norm = v.trim().to_ascii_lowercase();
                    if norm == "failover" || norm == "merge" {
                        cfg.search_mode = norm;
                    } else {
                        return Err(ConfigError::InvalidSetting {
                            key: "search.mode",
                            value: v.clone(),
                            expected: "failover or merge",
                        });
                    }
                }
                if let Some(v) = nested.merge_sources {
                    cfg.search_merge_sources = v.max(2);
                }
                if let Some(v) = nested.allow_free_fallback {
                    cfg.search_allow_free_fallback = v;
                }
                if let Some(v) = &nested.demote_hosts {
                    cfg.search_demote_hosts = v.clone();
                }
                if let Some(v) = &nested.prefer_hosts {
                    cfg.search_prefer_hosts = v.clone();
                }
                if let Some(v) = nested.use_default_demotions {
                    cfg.search_use_default_demotions = v;
                }
                if let Some(map) = &nested.providers {
                    for (id, p) in map {
                        let key = id.trim().to_ascii_lowercase();
                        if key.is_empty() { continue; }
                        let entry = cfg.search_providers.entry(key).or_default();
                        if let Some(k) = &p.api_key {
                            entry.api_key = Some(k.clone());
                        }
                        if let Some(u) = &p.base_url {
                            entry.base_url = Some(u.clone());
                        }
                        if let Some(e) = p.enabled {
                            entry.enabled = e;
                        }
                    }
                }
            }
            if let Some(nested) = &layer.fetch {
                if let Some(v) = nested.max_chars {
                    cfg.fetch_max_chars = v.clamp(500, 30_000);
                }
                if let Some(v) = nested.cache_ttl_secs {
                    cfg.fetch_cache_ttl_secs = v;
                }
                if let Some(v) = nested.browser_fallback {
                    cfg.fetch_browser_fallback = v;
                }
                if let Some(v) = nested.remote_fallback {
                    cfg.fetch_remote_fallback = v;
                }
            }
            if let Some(v) = &layer.search_priority {
                cfg.search_priority = v.clone();
            }
            if let Some(v) = layer.memory_auto_extract {
                cfg.memory_auto_extract = v;
            }
            if let Some(v) = layer.memory_auto_consolidate {
                cfg.memory_auto_consolidate = v;
            }
            if let Some(v) = &layer.search_disabled {
                cfg.search_disabled = v.clone();
            }
            if let Some(v) = &layer.search_mode {
                let norm = v.trim().to_ascii_lowercase();
                if norm == "failover" || norm == "merge" {
                    cfg.search_mode = norm;
                } else {
                    return Err(ConfigError::InvalidSetting {
                        key: "search_mode",
                        value: v.clone(),
                        expected: "failover or merge",
                    });
                }
            }
            if let Some(v) = layer.search_merge_sources {
                cfg.search_merge_sources = v.max(2);
            }
            if let Some(v) = layer.search_allow_free_fallback {
                cfg.search_allow_free_fallback = v;
            }
            if let Some(v) = &layer.search_demote_hosts {
                cfg.search_demote_hosts = v.clone();
            }
            if let Some(v) = &layer.search_prefer_hosts {
                cfg.search_prefer_hosts = v.clone();
            }
            if let Some(v) = layer.search_use_default_demotions {
                cfg.search_use_default_demotions = v;
            }
            if let Some(v) = layer.fetch_max_chars {
                cfg.fetch_max_chars = v.clamp(500, 30_000);
            }
            if let Some(v) = layer.fetch_cache_ttl_secs {
                cfg.fetch_cache_ttl_secs = v;
            }
            if let Some(v) = layer.fetch_browser_fallback {
                cfg.fetch_browser_fallback = v;
            }
            if let Some(v) = layer.fetch_remote_fallback {
                cfg.fetch_remote_fallback = v;
            }
            if let Some(model) = &layer.model {
                if !model.trim().is_empty() {
                    cfg.model = model.trim().to_string();
                }
            }
            if let Some(raw) = &layer.provider {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let norm = trimmed.to_ascii_lowercase();
                    if norm == "openai" || norm == "anthropic" {
                        cfg.provider = Some(norm);
                    } else {
                        return Err(ConfigError::InvalidSetting {
                            key: "provider",
                            value: raw.clone(),
                            expected: "one of openai, anthropic",
                        });
                    }
                }
            }
            if let Some(raw) = &layer.reasoning_effort {
                if !raw.trim().is_empty() {
                    let Some(level) = normalize_reasoning_effort(raw) else {
                        return Err(ConfigError::InvalidSetting {
                            key: "reasoning_effort",
                            value: raw.clone(),
                            expected: "one of none, low, medium, high, xhigh, max",
                        });
                    };
                    cfg.reasoning_effort = Some(level.to_string());
                }
            }
            if let Some(max_turns) = layer.max_turns {
                validate_setting_min("max_turns", max_turns, 1, "a positive integer")?;
                cfg.max_turns = max_turns;
            }
            if let Some(ms) = layer.bash_timeout_ms {
                validate_setting_min("bash_timeout_ms", ms, 1, "a positive integer (milliseconds)")?;
                cfg.bash_timeout_ms = ms;
            }
            if let Some(chars) = layer.max_result_size_chars {
                validate_setting_min(
                    "max_result_size_chars",
                    chars,
                    MIN_MAX_RESULT_SIZE_CHARS,
                    "an integer >= 1000 (characters)",
                )?;
                cfg.max_result_size_chars = chars;
            }
            if let Some(max_tokens) = layer.max_tokens {
                validate_setting_min("max_tokens", max_tokens, 1, "a positive integer")?;
                cfg.max_tokens = max_tokens;
            }
            if let Some(auto_compact) = layer.auto_compact {
                cfg.auto_compact = auto_compact;
            }
            if let Some(microcompact) = layer.microcompact {
                cfg.microcompact = microcompact;
            }
            if let Some(threshold) = layer.auto_compact_threshold_tokens {
                validate_setting_min(
                    "auto_compact_threshold_tokens",
                    threshold,
                    MIN_AUTO_COMPACT_THRESHOLD_TOKENS,
                    "an integer >= 1000 (tokens)",
                )?;
                cfg.auto_compact_threshold_tokens = threshold;
            }
            if let Some(keep) = layer.microcompact_keep_tool_results {
                // `usize` already enforces >= 0.
                cfg.microcompact_keep_tool_results = keep;
            }
            if let Some(limits) = &layer.model_limits {
                merge_model_limits(&mut cfg.model_limits, limits);
            }
            if let Some(budget) = layer.skill_listing_char_budget {
                // `usize` already enforces >= 0.
                cfg.skill_listing_char_budget = budget;
            }
            if let Some(timeout) = layer.async_task_wait_timeout_ms {
                // `u64` already enforces >= 0.
                cfg.async_task_wait_timeout_ms = timeout;
            }
            if let Some(value) = layer.agent_background_default {
                cfg.agent_background_default = value;
            }
            if let Some(value) = layer.wait_background_on_end {
                cfg.wait_background_on_end = value;
            }
            if let Some(value) = layer.subagent_max_turns {
                validate_setting_range(
                    "subagent_max_turns",
                    value,
                    1,
                    MAX_SUBAGENT_MAX_TURNS,
                    "an integer between 1 and 500",
                )?;
                cfg.subagent_max_turns = value;
            }
            if let Some(value) = layer.llm_max_retries {
                validate_setting_range(
                    "llm_max_retries",
                    value,
                    0,
                    MAX_LLM_MAX_RETRIES,
                    "an integer between 0 and 20",
                )?;
                cfg.llm_max_retries = value;
            }
            if let Some(value) = layer.llm_retry_base_ms {
                cfg.llm_retry_base_ms = value;
            }
            if let Some(value) = layer.llm_retry_max_ms {
                cfg.llm_retry_max_ms = value;
            }
            if let Some(models) = &layer.llm_fallback_models {
                cfg.llm_fallback_models = models
                    .iter()
                    .map(|model| model.trim())
                    .filter(|model| !model.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            if let Some(value) = layer.llm_retry_mid_stream {
                cfg.llm_retry_mid_stream = value;
            }
            if let Some(mode) = layer.permission_mode {
                cfg.permission_mode = mode;
            }
            // Rules and hooks from every layer accumulate (higher layers do not drop
            // lower-layer deny/ask/allow rules or hooks).
            if let Some(permissions) = &layer.permissions {
                cfg.permissions.allow.extend(permissions.allow.iter().cloned());
                cfg.permissions.ask.extend(permissions.ask.iter().cloned());
                cfg.permissions.deny.extend(permissions.deny.iter().cloned());
            }
            // The dangerous-operation gate is replaced whole by the highest layer that sets it.
            if let Some(risk_gate) = &layer.risk_gate {
                cfg.risk_gate = risk_gate.clone();
                cfg.risk_gate.normalize();
            }
            if let Some(hooks) = &layer.hooks {
                cfg.hooks.pre_tool_use.extend(hooks.pre_tool_use.iter().cloned());
                cfg.hooks.post_tool_use.extend(hooks.post_tool_use.iter().cloned());
                cfg.hooks.post_tool_use_failure.extend(hooks.post_tool_use_failure.iter().cloned());
            }
            // MCP servers: the project layer overrides a user server with the same name; other
            // servers from both layers are kept.
            for (name, server) in &layer.mcp_servers {
                let mut server = server.clone();
                server.name = name.clone();
                cfg.mcp_servers.insert(name.clone(), server);
            }
            if let Some(timeout_ms) = layer.mcp_timeout_ms {
                validate_setting_min(
                    "mcp_timeout_ms",
                    timeout_ms,
                    1,
                    "a positive integer (milliseconds)",
                )?;
                cfg.mcp_timeout_ms = timeout_ms;
            }
            if let Some(keep) = layer.tool_output_keep_files {
                cfg.tool_output_keep_files = keep;
            }
            if let Some(dir) = &layer.session_dir {
                if !dir.as_os_str().is_empty() {
                    cfg.session_dir = Some(dir.clone());
                }
            }
            if let Some(coordinator_mode) = layer.coordinator_mode {
                cfg.coordinator_mode = coordinator_mode;
            }
            if let Some(mode) = layer.engagement_mode {
                cfg.engagement_mode = mode;
            }
            if let Some(nested) = &layer.browser {
                if let Some(v) = nested.enabled {
                    cfg.browser_enabled = v;
                }
                if let Some(dir) = &nested.dir {
                    if !dir.as_os_str().is_empty() {
                        cfg.browser_dir = Some(dir.clone());
                    }
                }
                if let Some(py) = &nested.python {
                    if !py.as_os_str().is_empty() {
                        cfg.browser_python = Some(py.clone());
                    }
                }
                if let Some(v) = nested.headless {
                    cfg.browser_headless = v;
                }
                if let Some(url) = &nested.cdp_url {
                    if !url.trim().is_empty() {
                        cfg.browser_cdp_url = Some(url.trim().to_string());
                    }
                }
                if let Some(ms) = nested.timeout_ms {
                    cfg.browser_timeout_ms = ms.max(1);
                    cfg.browser_start_timeout_ms = (ms.saturating_mul(2)).max(1);
                }
                if let Some(ms) = nested.start_timeout_ms {
                    cfg.browser_start_timeout_ms = ms.max(1);
                }
            }
            if let Some(v) = layer.browser_enabled {
                cfg.browser_enabled = v;
            }
            if let Some(dir) = &layer.browser_dir {
                if !dir.as_os_str().is_empty() {
                    cfg.browser_dir = Some(dir.clone());
                }
            }
            if let Some(py) = &layer.browser_python {
                if !py.as_os_str().is_empty() {
                    cfg.browser_python = Some(py.clone());
                }
            }
            if let Some(v) = layer.browser_headless {
                cfg.browser_headless = v;
            }
            if let Some(url) = &layer.browser_cdp_url {
                if !url.trim().is_empty() {
                    cfg.browser_cdp_url = Some(url.trim().to_string());
                }
            }
            if let Some(ms) = layer.browser_timeout_ms {
                cfg.browser_timeout_ms = ms.max(1);
                if layer.browser_start_timeout_ms.is_none() {
                    cfg.browser_start_timeout_ms = ms.saturating_mul(2).max(1);
                }
            }
            if let Some(ms) = layer.browser_start_timeout_ms {
                cfg.browser_start_timeout_ms = ms.max(1);
            }
            if let Some(nested) = &layer.traffic {
                if let Some(v) = nested.enabled {
                    cfg.traffic_enabled = v;
                }
                if let Some(n) = nested.max_entries {
                    cfg.traffic_max_entries = n;
                }
                if let Some(n) = nested.max_body_bytes {
                    cfg.traffic_max_body_bytes = n;
                }
                if let Some(n) = nested.script_max_body_bytes {
                    cfg.traffic_script_max_body_bytes = n;
                }
            }
            if let Some(v) = layer.traffic_enabled {
                cfg.traffic_enabled = v;
            }
            if let Some(n) = layer.traffic_max_entries {
                cfg.traffic_max_entries = n;
            }
            if let Some(n) = layer.traffic_max_body_bytes {
                cfg.traffic_max_body_bytes = n;
            }
            if let Some(n) = layer.traffic_script_max_body_bytes {
                cfg.traffic_script_max_body_bytes = n;
            }
            if let Some(v) = layer.sitemap_enabled {
                cfg.sitemap_enabled = v;
            }
            if let Some(v) = layer.sitemap_persist {
                cfg.sitemap_persist = v;
            }
            if let Some(nested) = &layer.browser {
                if let Some(v) = &nested.allow_domains {
                    cfg.browser_allow_domains = v.clone();
                }
                if let Some(v) = &nested.block_domains {
                    cfg.browser_block_domains = v.clone();
                }
                if let Some(v) = nested.block_private {
                    cfg.browser_block_private = v;
                }
                if let Some(v) = nested.idle_timeout_ms {
                    cfg.browser_idle_timeout_ms = v;
                }
                if let Some(v) = nested.max_tabs {
                    cfg.browser_max_tabs = v.max(1);
                }
                if let Some(v) = nested.max_instances {
                    cfg.browser_max_instances = v.max(1);
                }
                if let Some(v) = &nested.sensitive_data {
                    for (k, val) in v {
                        cfg.sensitive_data.insert(k.clone(), val.clone());
                    }
                }
            }
            if let Some(v) = &layer.browser_allow_domains {
                cfg.browser_allow_domains = v.clone();
            }
            if let Some(v) = &layer.browser_block_domains {
                cfg.browser_block_domains = v.clone();
            }
            if let Some(v) = layer.browser_block_private {
                cfg.browser_block_private = v;
            }
            if let Some(v) = layer.browser_allow_metadata {
                cfg.browser_allow_metadata = v;
            }
            if let Some(v) = layer.browser_idle_timeout_ms {
                cfg.browser_idle_timeout_ms = v;
            }
            if let Some(v) = layer.browser_max_tabs {
                cfg.browser_max_tabs = v.max(1);
            }
            if let Some(v) = layer.browser_max_instances {
                cfg.browser_max_instances = v.max(1);
            }
            if let Some(nested) = &layer.traffic {
                if let Some(v) = nested.persist {
                    cfg.traffic_persist = v;
                }
            }
            if let Some(v) = layer.traffic_persist {
                cfg.traffic_persist = v;
            }
            if let Some(v) = &layer.sensitive_data {
                for (k, val) in v {
                    cfg.sensitive_data.insert(k.clone(), val.clone());
                }
            }
            if let Some(days) = layer.log_retention_days {
                validate_setting_min("log_retention_days", days, 1, "a positive integer (days)")?;
                cfg.log_retention_days = days;
            }
            if let Some(value) = layer.project_env_enabled {
                cfg.project_env_enabled = value;
            }
            if let Some(image) = &layer.project_env_image {
                let trimmed = image.trim();
                if trimmed.is_empty() || trimmed.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                    return Err(ConfigError::InvalidSetting {
                        key: "project_env_image",
                        value: image.clone(),
                        expected: "a non-empty image name without whitespace",
                    });
                }
                cfg.project_env_image = trimmed.to_string();
            }
            if let Some(minutes) = layer.project_env_idle_minutes {
                cfg.project_env_idle_minutes = minutes;
            }
            if let Some(url) = &layer.recon_base_url {
                cfg.recon_base_url = normalize_recon_base_url(url).map_err(|_| {
                    ConfigError::InvalidSetting {
                        key: "recon_base_url",
                        value: url.clone(),
                        expected: "a non-empty http:// or https:// base URL",
                    }
                })?;
            }
        }

        let env_str = |name: &str| env(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());


        if let Some(model) = env_str("OXSY_MODEL") {
            cfg.model = model;
        }
        if let Some(raw) = env_str("OXSY_PROVIDER") {
            let norm = raw.trim().to_ascii_lowercase();
            if norm == "openai" || norm == "anthropic" {
                cfg.provider = Some(norm);
            }
            // Invalid OXSY_PROVIDER values are ignored for backward compatibility with the
            // historical provider resolution (they fall through to the default provider).
        }
        if let Some(raw) = env_str("OXSY_REASONING_EFFORT") {
            let Some(level) = normalize_reasoning_effort(&raw) else {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_REASONING_EFFORT",
                    value: raw,
                    expected: "one of none, low, medium, high, xhigh, max",
                });
            };
            cfg.reasoning_effort = Some(level.to_string());
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_MAX_TURNS",
            1,
            u32::MAX,
            "a positive integer",
        )? {
            cfg.max_turns = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_BASH_TIMEOUT_MS",
            1,
            u64::MAX,
            "a positive integer (milliseconds)",
        )? {
            cfg.bash_timeout_ms = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_MAX_RESULT_CHARS",
            MIN_MAX_RESULT_SIZE_CHARS,
            usize::MAX,
            "an integer >= 1000 (characters)",
        )? {
            cfg.max_result_size_chars = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_MAX_TOKENS",
            1,
            i64::MAX,
            "a positive integer",
        )? {
            cfg.max_tokens = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_AUTO_COMPACT")? {
            cfg.auto_compact = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_MICROCOMPACT")? {
            cfg.microcompact = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_AUTO_COMPACT_THRESHOLD",
            MIN_AUTO_COMPACT_THRESHOLD_TOKENS,
            usize::MAX,
            "an integer >= 1000 (tokens)",
        )? {
            cfg.auto_compact_threshold_tokens = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_MICROCOMPACT_KEEP",
            0,
            usize::MAX,
            "a non-negative integer",
        )? {
            cfg.microcompact_keep_tool_results = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_SKILL_LISTING_BUDGET",
            0,
            usize::MAX,
            "a non-negative integer (characters)",
        )? {
            cfg.skill_listing_char_budget = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS",
            0,
            u64::MAX,
            "a non-negative integer (milliseconds)",
        )? {
            cfg.async_task_wait_timeout_ms = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_AGENT_BACKGROUND_DEFAULT")? {
            cfg.agent_background_default = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_WAIT_BACKGROUND_ON_END")? {
            cfg.wait_background_on_end = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_LOG_RETENTION_DAYS",
            1,
            u32::MAX,
            "a positive integer (days)",
        )? {
            cfg.log_retention_days = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_PROJECT_ENV_ENABLED")? {
            cfg.project_env_enabled = value;
        }
        if let Some(image) = env_str("OXSY_PROJECT_ENV_IMAGE") {
            if image.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_PROJECT_ENV_IMAGE",
                    value: image,
                    expected: "a non-empty image name without whitespace",
                });
            }
            cfg.project_env_image = image;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_PROJECT_ENV_IDLE_MINUTES",
            0,
            u64::MAX,
            "a non-negative integer (minutes)",
        )? {
            cfg.project_env_idle_minutes = value;
        }
        if let Some(raw) = env_str("OXSY_RECON_URL") {
            cfg.recon_base_url = normalize_recon_base_url(&raw).map_err(|_| ConfigError::InvalidEnv {
                name: "OXSY_RECON_URL",
                value: raw,
                expected: "a non-empty http:// or https:// base URL",
            })?;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_SUBAGENT_MAX_TURNS",
            1,
            MAX_SUBAGENT_MAX_TURNS,
            "an integer between 1 and 500",
        )? {
            cfg.subagent_max_turns = value;
        }
        if let Some(value) = parse_env_range(
            &env,
            "OXSY_LLM_MAX_RETRIES",
            0,
            MAX_LLM_MAX_RETRIES,
            "an integer between 0 and 20",
        )? {
            cfg.llm_max_retries = value;
        }
        if let Some(value) = parse_env(
            &env,
            "OXSY_LLM_RETRY_BASE_MS",
            "a non-negative integer (milliseconds)",
        )? {
            cfg.llm_retry_base_ms = value;
        }
        if let Some(value) = parse_env(
            &env,
            "OXSY_LLM_RETRY_MAX_MS",
            "a non-negative integer (milliseconds)",
        )? {
            cfg.llm_retry_max_ms = value;
        }
        if let Some(raw) = env_str(llm_fallback_models_env_name()) {
            cfg.llm_fallback_models = raw
                .split(',')
                .map(str::trim)
                .filter(|model| !model.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_LLM_RETRY_MID_STREAM")? {
            cfg.llm_retry_mid_stream = value;
        }
        if let Some(raw) = env_str("OXSY_PERMISSION_MODE") {
            cfg.permission_mode = raw.parse::<PermissionMode>().map_err(|_| ConfigError::InvalidEnv {
                name: "OXSY_PERMISSION_MODE",
                value: raw.clone(),
                expected: "one of default, acceptEdits, plan, bypassPermissions, dontAsk",
            })?;
        }
        cfg.risk_gate.apply_env(&env).map_err(|(name, value)| ConfigError::InvalidEnv {
            name,
            value,
            expected: match name {
                "OXSY_RISK_GATE" => "a boolean (true/false, 1/0, yes/no, on/off)",
                "OXSY_RISK_GATE_LEVEL" => "one of high, high_and_medium, all_writes",
                _ => "a path list",
            },
        })?;
        if let Some(value) = parse_env_bool(&env, "OXSY_HOOKS")? {
            cfg.hooks_enabled = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_MEMORY_AUTO_EXTRACT")? {
            cfg.memory_auto_extract = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_MEMORY_AUTO_CONSOLIDATE")? {
            cfg.memory_auto_consolidate = value;
        }
        if let Some(value) = parse_env::<u64, _>(
            &env,
            "OXSY_MCP_TIMEOUT_MS",
            "a positive integer (milliseconds)",
        )? {
            if value == 0 {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_MCP_TIMEOUT_MS",
                    value: "0".to_string(),
                    expected: "a positive integer (milliseconds)",
                });
            }
            cfg.mcp_timeout_ms = value;
        }
        if let Some(value) = parse_env(
            &env,
            "OXSY_TOOL_OUTPUT_KEEP",
            "a non-negative integer (file count)",
        )? {
            cfg.tool_output_keep_files = value;
        }
        if let Some(dir) = env_str("OXSY_SESSION_DIR") {
            cfg.session_dir = Some(PathBuf::from(dir));
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_COORDINATOR_MODE")? {
            cfg.coordinator_mode = value;
        }
        if let Some(raw) = env_str("OXSY_ENGAGEMENT_MODE") {
            cfg.engagement_mode = raw.parse::<EngagementMode>().map_err(|_| ConfigError::InvalidEnv {
                name: "OXSY_ENGAGEMENT_MODE",
                value: raw.clone(),
                expected: "one of red_team, src",
            })?;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_BROWSER_ENABLED")? {
            cfg.browser_enabled = value;
        }
        if let Some(dir) = env_str("OXSY_BROWSER_DIR") {
            cfg.browser_dir = Some(PathBuf::from(dir));
        }
        if let Some(py) = env_str("OXSY_BROWSER_PYTHON") {
            cfg.browser_python = Some(PathBuf::from(py));
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_BROWSER_HEADLESS")? {
            cfg.browser_headless = value;
        }
        if let Some(raw) = env("OXSY_BROWSER_CDP_URL") {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
                cfg.browser_cdp_url = None;
            } else {
                cfg.browser_cdp_url = Some(trimmed.to_string());
            }
        }
        if let Some(value) = parse_env::<u64, _>(
            &env,
            "OXSY_BROWSER_TIMEOUT_MS",
            "a positive integer (milliseconds)",
        )? {
            if value == 0 {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_BROWSER_TIMEOUT_MS",
                    value: "0".to_string(),
                    expected: "a positive integer (milliseconds)",
                });
            }
            cfg.browser_timeout_ms = value;
            if env_str("OXSY_BROWSER_START_TIMEOUT_MS").is_none() {
                cfg.browser_start_timeout_ms = value.saturating_mul(2).max(1);
            }
        }
        if let Some(value) = parse_env::<u64, _>(
            &env,
            "OXSY_BROWSER_START_TIMEOUT_MS",
            "a positive integer (milliseconds)",
        )? {
            if value == 0 {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_BROWSER_START_TIMEOUT_MS",
                    value: "0".to_string(),
                    expected: "a positive integer (milliseconds)",
                });
            }
            cfg.browser_start_timeout_ms = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_TRAFFIC_ENABLED")? {
            cfg.traffic_enabled = value;
        }
        if let Some(value) = parse_env(&env, "OXSY_TRAFFIC_MAX_ENTRIES", "a non-negative integer")? {
            cfg.traffic_max_entries = value;
        }
        if let Some(value) =
            parse_env(&env, "OXSY_TRAFFIC_MAX_BODY_BYTES", "a non-negative integer (bytes)")?
        {
            cfg.traffic_max_body_bytes = value;
        }
        if let Some(value) =
            parse_env(&env, "OXSY_TRAFFIC_SCRIPT_MAX_BODY_BYTES", "a non-negative integer (bytes)")?
        {
            cfg.traffic_script_max_body_bytes = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_SITEMAP_ENABLED")? {
            cfg.sitemap_enabled = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_SITEMAP_PERSIST")? {
            cfg.sitemap_persist = value;
        }
        if let Some(raw) = env_str("OXSY_BROWSER_ALLOW_DOMAINS") {
            cfg.browser_allow_domains = parse_csv_list(&raw);
        }
        if let Some(raw) = env_str("OXSY_BROWSER_BLOCK_DOMAINS") {
            cfg.browser_block_domains = parse_csv_list(&raw);
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_BROWSER_BLOCK_PRIVATE")? {
            cfg.browser_block_private = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_BROWSER_ALLOW_METADATA")? {
            cfg.browser_allow_metadata = value;
        }
        if let Some(value) =
            parse_env(&env, "OXSY_BROWSER_IDLE_TIMEOUT_MS", "a non-negative integer (ms, 0 disables)")?
        {
            cfg.browser_idle_timeout_ms = value;
        }
        if let Some(value) = parse_env_bool(&env, "OXSY_TRAFFIC_PERSIST")? {
            cfg.traffic_persist = value;
        }
        if let Some(value) = parse_env::<u32, _>(&env, "OXSY_BROWSER_MAX_TABS", "a positive integer (tabs)")? {
            if value == 0 {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_BROWSER_MAX_TABS",
                    value: "0".to_string(),
                    expected: "a positive integer (tabs)",
                });
            }
            cfg.browser_max_tabs = value;
        }
        if let Some(value) = parse_env(&env, "OXSY_BROWSER_MAX_INSTANCES", "a positive integer (instances)")? {
            let v: usize = value;
            if v == 0 {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_BROWSER_MAX_INSTANCES",
                    value: "0".to_string(),
                    expected: "a positive integer (instances)",
                });
            }
            cfg.browser_max_instances = v;
        }

        // `OXSY_BASE_URL` is the project-specific override; `ANTHROPIC_BASE_URL` is the
        // standard SDK variable and is honored as well.
        cfg.base_url = env_str("OXSY_BASE_URL").or_else(|| env_str("ANTHROPIC_BASE_URL"));
        cfg.api_key = env_str("ANTHROPIC_API_KEY");
        // OpenAI credentials / endpoint are a separate channel and never fall back to the
        // Anthropic values above (`OPENAI_*` env wins over `openai_*` settings).
        if let Some(url) = env_str("OPENAI_BASE_URL") {
            cfg.openai_base_url = Some(url);
        }
        if let Some(key) = env_str("OPENAI_API_KEY") {
            cfg.openai_api_key = Some(key);
        }

        if let Some(raw) = env("OXSY_SEARCH_PRIORITY") {
            let list = parse_csv_list(&raw);
            if !list.is_empty() || raw.trim().is_empty() {
                cfg.search_priority = list;
            }
        }
        if let Some(raw) = env("OXSY_SEARCH_DISABLED") {
            cfg.search_disabled = parse_csv_list(&raw);
        }
        if let Some(raw) = env_str("OXSY_SEARCH_MODE") {
            let norm = raw.trim().to_ascii_lowercase();
            if norm != "failover" && norm != "merge" {
                return Err(ConfigError::InvalidEnv {
                    name: "OXSY_SEARCH_MODE",
                    value: raw,
                    expected: "failover or merge",
                });
            }
            cfg.search_mode = norm;
        }
        if let Some(v) = parse_env::<usize, _>(&env, "OXSY_SEARCH_MERGE_SOURCES", "an integer >= 2")? {
            cfg.search_merge_sources = v.max(2);
        }
        if let Some(v) = parse_env_bool(&env, "OXSY_SEARCH_ALLOW_FREE_FALLBACK")? {
            cfg.search_allow_free_fallback = v;
        }
        if let Some(raw) = env("OXSY_SEARCH_DEMOTE_HOSTS") {
            cfg.search_demote_hosts = parse_csv_list(&raw);
        }
        if let Some(raw) = env("OXSY_SEARCH_PREFER_HOSTS") {
            cfg.search_prefer_hosts = parse_csv_list(&raw);
        }
        if let Some(v) = parse_env_bool(&env, "OXSY_SEARCH_USE_DEFAULT_DEMOTIONS")? {
            cfg.search_use_default_demotions = v;
        }
        if let Some(v) = parse_env::<usize, _>(&env, "OXSY_FETCH_MAX_CHARS", "a positive integer (chars)")? {
            cfg.fetch_max_chars = v.clamp(500, 30_000);
        }
        if let Some(v) = parse_env::<u64, _>(&env, "OXSY_FETCH_CACHE_TTL_SECS", "a non-negative integer (seconds)")? {
            cfg.fetch_cache_ttl_secs = v;
        }
        if let Some(v) = parse_env_bool(&env, "OXSY_FETCH_BROWSER_FALLBACK")? {
            cfg.fetch_browser_fallback = v;
        }
        if let Some(v) = parse_env_bool(&env, "OXSY_FETCH_REMOTE_FALLBACK")? {
            cfg.fetch_remote_fallback = v;
        }
        // Search provider credentials from environment variables (override settings.json).
        let key_env_pairs: [(&str, &str); 4] = [
            ("exa", "EXA_API_KEY"),
            ("parallel", "PARALLEL_API_KEY"),
            ("anysearch", "ANYSEARCH_API_KEY"),
            ("tavily", "TAVILY_API_KEY"),
        ];
        for (pid, ename) in key_env_pairs {
            if let Some(k) = env_str(ename) {
                cfg.search_providers.entry(pid.to_string()).or_default().api_key = Some(k);
            }
        }
        if let Some(k) = env_str("BRAVE_API_KEY").or_else(|| env_str("BRAVE_SEARCH_API_KEY")) {
            cfg.search_providers.entry("brave".to_string()).or_default().api_key = Some(k);
        }
        if let Some(u) = env_str("SEARXNG_URL") {
            cfg.search_providers.entry("searxng".to_string()).or_default().base_url = Some(u);
        }
        if let Some(t) = env_str("SEARXNG_TOKEN") {
            cfg.search_providers.entry("searxng".to_string()).or_default().api_key = Some(t);
        }

        if cfg.llm_retry_base_ms > cfg.llm_retry_max_ms {
            return Err(ConfigError::InvalidSetting {
                key: "llm_retry_base_ms",
                value: cfg.llm_retry_base_ms.to_string(),
                expected: "<= llm_retry_max_ms",
            });
        }

        // Publish the resolved gate so every `PermissionChecker` built from this `Config`
        // (agent contexts, subagents, Web hot-reload) applies the same dangerous-operation
        // policy without each call site threading it through.
        crate::permissions::set_default_risk_gate(cfg.risk_gate.clone());

        Ok(cfg)
    }

    /// Validate the invariants of an already-merged [`Config`] (used by the Web config API to
    /// reject invalid on-disk settings before they are injected into the runtime).
    pub fn validate_effective(&self) -> Result<(), ConfigError> {
        validate_setting_min("max_turns", self.max_turns, 1, "a positive integer")?;
        validate_setting_min(
            "bash_timeout_ms",
            self.bash_timeout_ms,
            1,
            "a positive integer (milliseconds)",
        )?;
        validate_setting_min("max_tokens", self.max_tokens, 1, "a positive integer")?;
        validate_setting_min(
            "max_result_size_chars",
            self.max_result_size_chars,
            MIN_MAX_RESULT_SIZE_CHARS,
            "an integer >= 1000 (characters)",
        )?;
        validate_setting_min(
            "auto_compact_threshold_tokens",
            self.auto_compact_threshold_tokens,
            MIN_AUTO_COMPACT_THRESHOLD_TOKENS,
            "an integer >= 1000 (tokens)",
        )?;
        validate_setting_range(
            "subagent_max_turns",
            self.subagent_max_turns,
            1,
            MAX_SUBAGENT_MAX_TURNS,
            "an integer between 1 and 500",
        )?;
        validate_setting_range(
            "llm_max_retries",
            self.llm_max_retries,
            0,
            MAX_LLM_MAX_RETRIES,
            "an integer between 0 and 20",
        )?;
        if self.llm_retry_base_ms > self.llm_retry_max_ms {
            return Err(ConfigError::InvalidSetting {
                key: "llm_retry_base_ms",
                value: self.llm_retry_base_ms.to_string(),
                expected: "<= llm_retry_max_ms",
            });
        }
        validate_setting_min(
            "mcp_timeout_ms",
            self.mcp_timeout_ms,
            1,
            "a positive integer (milliseconds)",
        )?;
        validate_setting_min(
            "log_retention_days",
            self.log_retention_days,
            1,
            "a positive integer (days)",
        )?;
        if self.project_env_image.trim().is_empty()
            || self
                .project_env_image
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(ConfigError::InvalidSetting {
                key: "project_env_image",
                value: self.project_env_image.clone(),
                expected: "a non-empty image name without whitespace",
            });
        }
        if let Some(provider) = &self.provider {
            let norm = provider.trim().to_ascii_lowercase();
            if norm != "openai" && norm != "anthropic" {
                return Err(ConfigError::InvalidSetting {
                    key: "provider",
                    value: provider.clone(),
                    expected: "one of openai, anthropic",
                });
            }
        }
        normalize_recon_base_url(&self.recon_base_url).map_err(|_| ConfigError::InvalidSetting {
            key: "recon_base_url",
            value: self.recon_base_url.clone(),
            expected: "a non-empty http:// or https:// base URL",
        })?;
        Ok(())
    }
}

/// Whether a Recon base URL IP literal (or a hostname's resolved address) is in a blocked
/// reserved / link-local / metadata / documentation / unspecified / multicast / broadcast range.
/// Loopback and RFC1918 / ULA intranet addresses stay allowed because Recon is commonly
/// deployed on the same host or LAN.
pub(crate) fn recon_url_ip_blocked(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv6Addr};
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(_) => ip,
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            (octets[0] == 0)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 224
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6 == Ipv6Addr::UNSPECIFIED
                || (first & 0xffc0) == 0xfe80
                || (first & 0xff00) == 0xff00
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

/// Validate and normalize a 0xSY Recon base URL: must be a non-empty `http://` or `https://`
/// URL without credentials, query or fragment, and must not target reserved / link-local /
/// documentation / cloud metadata / unspecified / multicast / broadcast addresses or metadata
/// hostnames. Loopback and RFC1918 / ULA intranet addresses are allowed. This is the synchronous
/// literal validation used for config load/PUT; [`crate::recon::HttpReconClient`] additionally
/// resolves hostnames at connection time with the same blocked-range policy. Trailing slashes
/// are stripped so endpoint construction can safely join `/api/...` paths.
pub fn normalize_recon_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("must be a non-empty http:// or https:// base URL without whitespace".to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| "must be a valid http:// or https:// base URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("must use http or https".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("must include a host".to_string());
    }
    // Reject any credentials, including an empty username with a password (`http://:pw@host`)
    // and a bare `@` in the authority (`http://@host`).
    let after_scheme = trimmed.split_once("://").map(|(_, rest)| rest).unwrap_or(trimmed);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if !parsed.username().is_empty()
        || parsed.password().is_some_and(|password| !password.is_empty())
        || authority.contains('@')
    {
        return Err("must not include credentials".to_string());
    }
    let host = parsed.host_str().unwrap_or_default();
    let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
    if matches!(normalized_host.as_str(), "metadata.google.internal" | "metadata") {
        return Err("must not target cloud metadata hostnames".to_string());
    }
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) if recon_url_ip_blocked(std::net::IpAddr::V4(ip)) => {
            return Err("must not target reserved, link-local, metadata, unspecified or multicast addresses".to_string());
        }
        Some(url::Host::Ipv6(ip)) if recon_url_ip_blocked(std::net::IpAddr::V6(ip)) => {
            return Err("must not target reserved, link-local, metadata, unspecified or multicast addresses".to_string());
        }
        _ => {}
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("must not include a query string or fragment".to_string());
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn env_non_blank(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn parse_env<T, F>(env: &F, name: &'static str, expected: &'static str) -> Result<Option<T>, ConfigError>
where
    T: FromStr,
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = env(name) else { return Ok(None) };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<T>()
        .map(Some)
        .map_err(|_| ConfigError::InvalidEnv { name, value: raw, expected })
}

fn validate_setting_min<T: PartialOrd + Copy + fmt::Display>(
    key: &'static str,
    value: T,
    min: T,
    expected: &'static str,
) -> Result<(), ConfigError> {
    if value < min {
        return Err(ConfigError::InvalidSetting { key, value: value.to_string(), expected });
    }
    Ok(())
}

fn validate_setting_range<T: PartialOrd + Copy + fmt::Display>(
    key: &'static str,
    value: T,
    min: T,
    max: T,
    expected: &'static str,
) -> Result<(), ConfigError> {
    if value < min || value > max {
        return Err(ConfigError::InvalidSetting { key, value: value.to_string(), expected });
    }
    Ok(())
}

/// Parse an environment variable as an integer within `min..=max`. Blank values are unset.
fn parse_env_range<T, F>(
    env: &F,
    name: &'static str,
    min: T,
    max: T,
    expected: &'static str,
) -> Result<Option<T>, ConfigError>
where
    T: FromStr + PartialOrd + Copy + fmt::Display,
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = env(name) else { return Ok(None) };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<T>()
        .map_err(|_| ConfigError::InvalidEnv { name, value: raw.clone(), expected })?;
    if parsed < min || parsed > max {
        return Err(ConfigError::InvalidEnv { name, value: raw, expected });
    }
    Ok(Some(parsed))
}

fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

fn de_opt_string_or_vec<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        Str(String),
        List(Vec<String>),
    }
    let opt = <Option<StringOrVec> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(match opt {
        None => None,
        Some(StringOrVec::Str(s)) => Some(parse_csv_list(&s)),
        Some(StringOrVec::List(v)) => Some(v.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()),
    })
}

/// Parse a boolean environment variable (`true/false`, `1/0`, `yes/no`, `on/off`).
fn parse_env_bool<F>(env: &F, name: &'static str) -> Result<Option<bool>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    const EXPECTED: &str = "a boolean (true/false, 1/0, yes/no, on/off)";
    let Some(raw) = env(name) else { return Ok(None) };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        _ => Err(ConfigError::InvalidEnv { name, value: raw, expected: EXPECTED }),
    }
}

/// Test-only helpers shared across modules.
#[cfg(test)]
pub(crate) mod test_support {
    use std::ffi::OsString;
    use std::path::PathBuf;

    /// Points `OXSY_HOME` at a fresh temporary directory for the guard's lifetime, restoring
    /// the previous value and removing the directory on drop. Holds the shared
    /// `OXSY_HOME_ENV_LOCK` so env-mutating tests are serialized (tests that need this guard
    /// must not lock `OXSY_HOME_ENV_LOCK` themselves).
    ///
    /// Use this in any test that reaches `oxsy_home_dir()`-derived state not already isolated
    /// by a temp `Config` path (background task manifests/logs, attachments, etc.).
    pub(crate) struct IsolatedOxsyHome {
        _lock: tokio::sync::MutexGuard<'static, ()>,
        dir: PathBuf,
        previous: Option<OsString>,
    }

    impl IsolatedOxsyHome {
        pub(crate) async fn new(label: &str) -> Self {
            let lock = crate::mcp::integration_tests::OXSY_HOME_ENV_LOCK.lock().await;
            let dir = std::env::temp_dir()
                .join(format!("oxsy-home-{label}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("create isolated OXSY_HOME");
            let previous = std::env::var_os("OXSY_HOME");
            // SAFETY: serialized by OXSY_HOME_ENV_LOCK; restored on drop.
            unsafe { std::env::set_var("OXSY_HOME", &dir) };
            Self { _lock: lock, dir, previous }
        }
    }

    impl Drop for IsolatedOxsyHome {
        fn drop(&mut self) {
            // SAFETY: `_lock` is still held during the drop body and released afterwards.
            match &self.previous {
                Some(value) => unsafe { std::env::set_var("OXSY_HOME", value) },
                None => unsafe { std::env::remove_var("OXSY_HOME") },
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn search_and_fetch_settings_layers_and_env_merge() {
        let user: FileSettings = serde_json::from_str(
            r#"{
                "search": {
                    "mode": "merge",
                    "priority": ["exa", "parallel"],
                    "allow_free_fallback": false,
                    "providers": { "tavily": { "api_key": "from-file" } }
                },
                "fetch": { "max_chars": 9000, "browser_fallback": false }
            }"#
        ).unwrap();
        let project: FileSettings = serde_json::from_str(
            r#"{ "search_mode": "failover", "fetch_max_chars": 15000 }"#
        ).unwrap();
        let base = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), |_| None).unwrap();
        assert_eq!(base.search_mode, "failover", "project flat overrides user nested");
        assert_eq!(base.search_priority, vec!["exa", "parallel"]);
        assert!(!base.search_allow_free_fallback);
        assert_eq!(base.fetch_max_chars, 15000);
        assert!(!base.fetch_browser_fallback);
        assert_eq!(
            base.search_providers.get("tavily").and_then(|p| p.api_key.as_deref()),
            Some("from-file")
        );

        let env = |name: &str| match name {
            "OXSY_SEARCH_MODE" => Some("merge".into()),
            "OXSY_SEARCH_PRIORITY" => Some("brave, parallel".into()),
            "TAVILY_API_KEY" => Some("env-tavily-key".into()),
            "BRAVE_SEARCH_API_KEY" => Some("env-brave-key".into()),
            "SEARXNG_URL" => Some("http://127.0.0.1:8888".into()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, env).unwrap();
        assert_eq!(cfg.search_mode, "merge");
        assert_eq!(cfg.search_priority, vec!["brave", "parallel"]);
        assert_eq!(
            cfg.search_providers.get("tavily").and_then(|p| p.api_key.as_deref()),
            Some("env-tavily-key"),
            "env key overrides file key"
        );
        assert!(cfg.search_providers.get("tavily").unwrap().enabled);
        assert_eq!(
            cfg.search_providers.get("brave").and_then(|p| p.api_key.as_deref()),
            Some("env-brave-key")
        );
        assert_eq!(
            cfg.search_providers.get("searxng").and_then(|p| p.base_url.as_deref()),
            Some("http://127.0.0.1:8888")
        );
        assert_eq!(cfg.fetch_max_chars, 9000);

        let bad_env = |name: &str| (name == "OXSY_SEARCH_MODE").then(|| "bogus".to_string());
        assert!(Config::resolve(Path::new("/tmp"), None, None, bad_env).is_err());
    }
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn defaults_are_applied() {
        let cfg = Config::resolve(Path::new("/tmp/proj"), None, None, no_env).unwrap();
        assert_eq!(cfg.model, DEFAULT_MODEL);
        assert_eq!(cfg.max_turns, 50);
        assert_eq!(cfg.bash_timeout_ms, 120_000);
        assert_eq!(cfg.max_result_size_chars, 30_000);
        assert_eq!(cfg.max_tokens, 16_000);
        assert_eq!(cfg.auto_compact, true);
        assert_eq!(cfg.microcompact, false);
        assert_eq!(cfg.auto_compact_threshold_tokens, 150_000);
        assert_eq!(cfg.microcompact_keep_tool_results, 5);
        assert!(cfg.model_limits.is_empty());
        assert_eq!(cfg.skill_listing_char_budget, 8_000);
        assert!(cfg.memory_auto_extract);
        assert!(cfg.memory_auto_consolidate);
        assert_eq!(cfg.async_task_wait_timeout_ms, 600_000);
        assert!(cfg.agent_background_default);
        assert!(cfg.wait_background_on_end);
        assert_eq!(cfg.subagent_max_turns, DEFAULT_SUBAGENT_MAX_TURNS);
        assert_eq!(cfg.subagent_max_turns, 50);
        assert_eq!(cfg.llm_max_retries, 4);
        assert_eq!(cfg.llm_retry_base_ms, 500);
        assert_eq!(cfg.llm_retry_max_ms, 15_000);
        assert!(cfg.llm_fallback_models.is_empty());
        assert!(!cfg.llm_retry_mid_stream);
        assert_eq!(cfg.permission_mode, crate::permissions::PermissionMode::BypassPermissions);
        assert_eq!(cfg.permissions, crate::permissions::PermissionSettings::default());
        assert_eq!(cfg.hooks, crate::hooks::HookSettings::default());
        assert!(cfg.hooks_enabled);
        assert_eq!(cfg.base_url, None);
        assert_eq!(cfg.api_key, None);
        assert_eq!(cfg.openai_base_url, None);
        assert_eq!(cfg.openai_api_key, None);
        assert_eq!(cfg.cwd, Path::new("/tmp/proj"));
    }

    #[test]
    fn project_settings_override_user_settings() {
        let user = FileSettings {
            model: Some("user-model".into()),
            max_turns: Some(10),
            bash_timeout_ms: Some(5_000),
            max_result_size_chars: Some(1_000),
            auto_compact: Some(false),
            auto_compact_threshold_tokens: Some(99_000),
            microcompact_keep_tool_results: Some(5),
            ..FileSettings::default()
        };
        let project = FileSettings {
            model: Some("project-model".into()),
            max_turns: None,
            bash_timeout_ms: Some(7_000),
            max_result_size_chars: None,
            max_tokens: None,
            ..FileSettings::default()
        };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.model, "project-model");
        assert_eq!(cfg.max_turns, 10);
        assert_eq!(cfg.bash_timeout_ms, 7_000);
        assert_eq!(cfg.max_result_size_chars, 1_000);
        assert_eq!(cfg.auto_compact, false);
        assert_eq!(cfg.auto_compact_threshold_tokens, 99_000);
        assert_eq!(cfg.microcompact_keep_tool_results, 5);
    }

    #[test]
    fn env_overrides_settings() {
        let project = FileSettings {
            model: Some("project-model".into()),
            max_turns: Some(10),
            bash_timeout_ms: Some(7_000),
            max_result_size_chars: Some(1_000),
            max_tokens: None,
            auto_compact: Some(false),
            ..FileSettings::default()
        };
        let env = |name: &str| match name {
            "OXSY_MODEL" => Some("env-model".to_string()),
            "OXSY_MAX_TURNS" => Some("3".to_string()),
            "OXSY_BASH_TIMEOUT_MS" => Some("2500".to_string()),
            "OXSY_MAX_RESULT_CHARS" => Some("1234".to_string()),
            "OXSY_AUTO_COMPACT" => Some("true".to_string()),
            "OXSY_MICROCOMPACT" => Some("off".to_string()),
            "OXSY_AUTO_COMPACT_THRESHOLD" => Some("50000".to_string()),
            "OXSY_MICROCOMPACT_KEEP" => Some("7".to_string()),
            "OXSY_SKILL_LISTING_BUDGET" => Some("4321".to_string()),
            "OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS" => Some("9000".to_string()),
            "ANTHROPIC_BASE_URL" => Some("http://standard:1".to_string()),
            "ANTHROPIC_API_KEY" => Some("  sk-test  ".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp/proj"), None, Some(&project), env).unwrap();
        assert_eq!(cfg.model, "env-model");
        assert_eq!(cfg.max_turns, 3);
        assert_eq!(cfg.bash_timeout_ms, 2_500);
        assert_eq!(cfg.max_result_size_chars, 1_234);
        assert_eq!(cfg.auto_compact, true, "env overrides settings");
        assert_eq!(cfg.microcompact, false);
        assert_eq!(cfg.auto_compact_threshold_tokens, 50_000);
        assert_eq!(cfg.microcompact_keep_tool_results, 7);
        assert_eq!(cfg.skill_listing_char_budget, 4_321);
        assert_eq!(cfg.async_task_wait_timeout_ms, 9_000);
        assert_eq!(cfg.base_url.as_deref(), Some("http://standard:1"));
        assert_eq!(cfg.api_key.as_deref(), Some("sk-test"));
    }

    #[test]
    fn model_limits_parse_validate_and_merge_across_layers() {
        let dir = std::env::temp_dir().join(format!("oxsy-config-limits-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            r#"{"model_limits":{"vendor/model":{"context_window":200000,"max_output_tokens":8192},"vendor/no-output":{"context_window":100000}}}"#,
        )
        .unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        let parsed_limits = parsed.model_limits.expect("model_limits parsed");
        assert_eq!(
            parsed_limits.get("vendor/model"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) })
        );
        assert_eq!(
            parsed_limits.get("vendor/no-output"),
            Some(&ModelLimits { context_window: 100_000, max_output_tokens: None })
        );
        let _ = std::fs::remove_dir_all(&dir);

        let user = FileSettings {
            model_limits: Some(HashMap::from([
                (
                    "vendor/model".to_string(),
                    ModelLimits { context_window: 100_000, max_output_tokens: Some(4_096) },
                ),
                (
                    "user/only".to_string(),
                    ModelLimits { context_window: 64_000, max_output_tokens: None },
                ),
                ("zero/window".to_string(), ModelLimits { context_window: 0, max_output_tokens: None }),
                ("".to_string(), ModelLimits { context_window: 1_000, max_output_tokens: None }),
                (
                    "zero/output".to_string(),
                    ModelLimits { context_window: 50_000, max_output_tokens: Some(0) },
                ),
            ])),
            ..FileSettings::default()
        };
        let project = FileSettings {
            model_limits: Some(HashMap::from([(
                "vendor/model".to_string(),
                ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) },
            )])),
            ..FileSettings::default()
        };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), no_env).unwrap();
        // The project layer overrides the same model id without dropping other user entries.
        assert_eq!(
            cfg.model_limits.get("vendor/model"),
            Some(&ModelLimits { context_window: 200_000, max_output_tokens: Some(8_192) })
        );
        assert_eq!(
            cfg.model_limits.get("user/only"),
            Some(&ModelLimits { context_window: 64_000, max_output_tokens: None })
        );
        // Invalid entries are ignored; Some(0) output normalizes to None.
        assert!(!cfg.model_limits.contains_key("zero/window"));
        assert!(!cfg.model_limits.contains_key(""));
        assert_eq!(
            cfg.model_limits.get("zero/output"),
            Some(&ModelLimits { context_window: 50_000, max_output_tokens: None })
        );
    }

    #[test]
    fn compact_settings_load_from_settings_file() {
        let dir = std::env::temp_dir().join(format!("oxsy-config-compact-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            r#"{"auto_compact":false,"microcompact":true,"auto_compact_threshold_tokens":12345,"microcompact_keep_tool_results":9}"#,
        )
        .unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.auto_compact, Some(false));
        assert_eq!(parsed.microcompact, Some(true));
        assert_eq!(parsed.auto_compact_threshold_tokens, Some(12_345));
        assert_eq!(parsed.microcompact_keep_tool_results, Some(9));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_task_wait_timeout_loads_from_settings_and_env() {
        let dir = std::env::temp_dir().join(format!("oxsy-config-async-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"async_task_wait_timeout_ms":12345}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.async_task_wait_timeout_ms, Some(12_345));
        let _ = std::fs::remove_dir_all(&dir);

        let cfg = Config::resolve(Path::new("/tmp"), Some(&parsed), None, no_env).unwrap();
        assert_eq!(cfg.async_task_wait_timeout_ms, 12_345);

        let env = |name: &str| (name == "OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS").then(|| "2500".to_string());
        let cfg = Config::resolve(Path::new("/tmp"), Some(&parsed), None, env).unwrap();
        assert_eq!(cfg.async_task_wait_timeout_ms, 2_500);

        let env = |name: &str| (name == "OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS").then(|| "soon".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS"), "{err}");
    }

    #[test]
    fn agent_background_default_and_wait_background_on_end_load_from_settings_and_env() {
        // Defaults: background-by-default agents, wait at end_turn.
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert!(cfg.agent_background_default);
        assert!(cfg.wait_background_on_end);

        // Settings file keys are recognized; project overrides user.
        let user = FileSettings {
            agent_background_default: Some(false),
            wait_background_on_end: Some(false),
            ..FileSettings::default()
        };
        let project = FileSettings {
            agent_background_default: Some(true),
            wait_background_on_end: Some(true),
            ..FileSettings::default()
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), no_env).unwrap();
        assert!(cfg.agent_background_default);
        assert!(cfg.wait_background_on_end);
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, no_env).unwrap();
        assert!(!cfg.agent_background_default);
        assert!(!cfg.wait_background_on_end);

        // Environment overrides settings (both boolean spellings).
        let env = |name: &str| match name {
            "OXSY_AGENT_BACKGROUND_DEFAULT" => Some("0".to_string()),
            "OXSY_WAIT_BACKGROUND_ON_END" => Some("off".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&project), None, env).unwrap();
        assert!(!cfg.agent_background_default);
        assert!(!cfg.wait_background_on_end);

        let env = |name: &str| match name {
            "OXSY_AGENT_BACKGROUND_DEFAULT" => Some("yes".to_string()),
            "OXSY_WAIT_BACKGROUND_ON_END" => Some("1".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, env).unwrap();
        assert!(cfg.agent_background_default);
        assert!(cfg.wait_background_on_end);

        // Invalid env values are rejected.
        let env = |name: &str| (name == "OXSY_AGENT_BACKGROUND_DEFAULT").then(|| "maybe".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_AGENT_BACKGROUND_DEFAULT"), "{err}");
        let env = |name: &str| (name == "OXSY_WAIT_BACKGROUND_ON_END").then(|| "sometimes".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_WAIT_BACKGROUND_ON_END"), "{err}");

        // JSON keys parse from a settings file.
        let dir = std::env::temp_dir().join(format!("oxsy-config-bg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            r#"{"agent_background_default":false,"wait_background_on_end":false}"#,
        )
        .unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.agent_background_default, Some(false));
        assert_eq!(parsed.wait_background_on_end, Some(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subagent_max_turns_loads_from_settings_and_env_and_validates_range() {
        // Default 50.
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(cfg.subagent_max_turns, DEFAULT_SUBAGENT_MAX_TURNS);
        assert_eq!(cfg.subagent_max_turns, 50);

        // Settings file keys are recognized; project overrides user.
        let user = FileSettings { subagent_max_turns: Some(25), ..FileSettings::default() };
        let project = FileSettings { subagent_max_turns: Some(30), ..FileSettings::default() };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.subagent_max_turns, 30);
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, no_env).unwrap();
        assert_eq!(cfg.subagent_max_turns, 25);

        // Environment overrides settings files (boundary values accepted).
        for raw in ["1", "500"] {
            let env = |name: &str| (name == "OXSY_SUBAGENT_MAX_TURNS").then(|| raw.to_string());
            let cfg = Config::resolve(Path::new("/tmp"), Some(&project), None, env).unwrap();
            assert_eq!(cfg.subagent_max_turns, raw.parse::<u32>().unwrap());
        }
        let env = |name: &str| match name {
            "OXSY_SUBAGENT_MAX_TURNS" => Some(" 42 ".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&project), None, env).unwrap();
        assert_eq!(cfg.subagent_max_turns, 42);

        // Invalid env values (0, above cap, non-integer) are rejected.
        for raw in ["0", "501", "many", "-1"] {
            let env = |name: &str| (name == "OXSY_SUBAGENT_MAX_TURNS").then(|| raw.to_string());
            let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
            assert!(err.to_string().contains("OXSY_SUBAGENT_MAX_TURNS"), "{raw}: {err}");
        }

        // Invalid settings file values are rejected.
        for value in [0u32, 501] {
            let layer = FileSettings { subagent_max_turns: Some(value), ..FileSettings::default() };
            let err = Config::resolve(Path::new("/tmp"), Some(&layer), None, no_env).unwrap_err();
            assert!(err.to_string().contains("subagent_max_turns"), "{value}: {err}");
        }

        // JSON key parses from a settings file.
        let dir = std::env::temp_dir().join(format!("oxsy-config-subagent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"subagent_max_turns":77}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.subagent_max_turns, Some(77));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_boolean_env_is_reported() {
        let env = |name: &str| (name == "OXSY_AUTO_COMPACT").then(|| "maybe".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("OXSY_AUTO_COMPACT"), "unexpected message: {msg}");
        assert!(msg.contains("maybe"), "unexpected message: {msg}");
    }

    #[test]
    fn oxsy_base_url_takes_precedence_over_anthropic_base_url() {
        let env = |name: &str| match name {
            "OXSY_BASE_URL" => Some("http://oxsy:2".to_string()),
            "ANTHROPIC_BASE_URL" => Some("http://standard:1".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, None, env).unwrap();
        assert_eq!(cfg.base_url.as_deref(), Some("http://oxsy:2"));
    }

    #[test]
    fn invalid_env_value_is_reported() {
        let env = |name: &str| (name == "OXSY_MAX_TURNS").then(|| "many".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("OXSY_MAX_TURNS"), "unexpected message: {msg}");
        assert!(msg.contains("many"), "unexpected message: {msg}");
    }

    #[test]
    fn settings_file_roundtrip_and_missing() {
        let dir = std::env::temp_dir().join(format!("oxsy-config-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(read_settings_file(&dir.join("missing.json")).unwrap().is_none());

        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"model":"m1","max_turns":7,"unknown_future_key":true}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.model.as_deref(), Some("m1"));
        assert_eq!(parsed.max_turns, Some(7));

        std::fs::write(&path, "{ not json").unwrap();
        let err = read_settings_file(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        assert!(err.to_string().contains("settings.json"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_file_parses_permission_mode_permissions_and_hooks() {
        let dir = std::env::temp_dir().join(format!("oxsy-config-perms-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            r#"{
                "permission_mode": "acceptEdits",
                "permissions": {
                    "allow": ["read", "bash(git *)"],
                    "ask": ["bash(git push*)"],
                    "deny": ["bash(rm *)"]
                },
                "hooks": {
                    "PreToolUse": [{"matcher": "bash", "command": "echo pre"}],
                    "PostToolUse": [{"matcher": "*", "command": "echo post"}],
                    "PostToolUseFailure": [{"matcher": "", "command": "echo fail"}]
                }
            }"#,
        )
        .unwrap();

        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.permission_mode, Some(crate::permissions::PermissionMode::AcceptEdits));
        let permissions = parsed.permissions.unwrap();
        assert_eq!(permissions.allow, vec!["read", "bash(git *)"]);
        assert_eq!(permissions.ask, vec!["bash(git push*)"]);
        assert_eq!(permissions.deny, vec!["bash(rm *)"]);
        let hooks = parsed.hooks.unwrap();
        assert_eq!(hooks.pre_tool_use.len(), 1);
        assert_eq!(hooks.pre_tool_use[0].matcher, "bash");
        assert_eq!(hooks.pre_tool_use[0].command, "echo pre");
        assert_eq!(hooks.post_tool_use[0].matcher, "*");
        assert_eq!(hooks.post_tool_use_failure[0].command, "echo fail");

        // Invalid permission mode in a settings file is a parse error, not silently ignored.
        std::fs::write(&path, r#"{"permission_mode": "turbo"}"#).unwrap();
        let err = read_settings_file(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        let msg = err.to_string();
        assert!(msg.contains("invalid permission mode"), "{msg}");
        assert!(msg.contains("turbo"), "{msg}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn permission_rules_and_hooks_accumulate_across_layers() {
        let user = FileSettings {
            permission_mode: Some(crate::permissions::PermissionMode::Default),
            permissions: Some(crate::permissions::PermissionSettings {
                allow: vec!["read".into()],
                ask: vec![],
                deny: vec!["bash(rm *)".into()],
            }),
            hooks: Some(crate::hooks::HookSettings {
                pre_tool_use: vec![crate::hooks::HookMatcherConfig {
                    matcher: "bash".into(),
                    command: "echo user".into(),
                    timeout_s: None,
                }],
                ..crate::hooks::HookSettings::default()
            }),
            ..FileSettings::default()
        };
        let project = FileSettings {
            permission_mode: Some(crate::permissions::PermissionMode::Plan),
            permissions: Some(crate::permissions::PermissionSettings {
                allow: vec!["bash(git status)".into()],
                ask: vec!["bash(git push*)".into()],
                deny: vec![],
            }),
            hooks: Some(crate::hooks::HookSettings {
                post_tool_use: vec![crate::hooks::HookMatcherConfig {
                    matcher: "*".into(),
                    command: "echo project".into(),
                    timeout_s: None,
                }],
                ..crate::hooks::HookSettings::default()
            }),
            ..FileSettings::default()
        };

        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.permission_mode, crate::permissions::PermissionMode::Plan, "project mode wins");
        assert_eq!(cfg.permissions.allow, vec!["read", "bash(git status)"]);
        assert_eq!(cfg.permissions.ask, vec!["bash(git push*)"]);
        assert_eq!(cfg.permissions.deny, vec!["bash(rm *)"], "user deny rules are kept");
        assert_eq!(cfg.hooks.pre_tool_use.len(), 1);
        assert_eq!(cfg.hooks.post_tool_use.len(), 1);
    }

    #[test]
    fn risk_gate_defaults_layers_and_env_overrides() {
        use crate::tools::risk::{RiskGateLevel, RiskGateSettings};
        let _reset_gate = crate::permissions::test_support::DefaultRiskGateResetGuard::new();
        let no_env = |_: &str| None;

        // Default: enabled at high_and_medium, no exemptions.
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(cfg.risk_gate, RiskGateSettings::default());
        assert!(cfg.risk_gate.enabled);
        assert_eq!(cfg.risk_gate.level, RiskGateLevel::HighAndMedium);

        // Settings layers: the higher layer replaces the whole gate block.
        let user: FileSettings = serde_json::from_str(
            r#"{"risk_gate": {"enabled": true, "level": "high", "exempt_paths": ["/tmp/scratch"]}}"#,
        )
        .unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, no_env).unwrap();
        assert_eq!(cfg.risk_gate.level, RiskGateLevel::High);
        assert_eq!(cfg.risk_gate.exempt_paths, vec!["/tmp/scratch/".to_string()]);
        let project: FileSettings =
            serde_json::from_str(r#"{"risk_gate": {"enabled": false}}"#).unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), no_env).unwrap();
        assert!(!cfg.risk_gate.enabled, "project layer replaces the user layer");
        assert!(cfg.risk_gate.exempt_paths.is_empty(), "the whole block is replaced");

        // Environment variables override settings.
        let env = |name: &str| match name {
            "OXSY_RISK_GATE" => Some("0".to_string()),
            "OXSY_RISK_GATE_LEVEL" => Some("all_writes".to_string()),
            "OXSY_RISK_GATE_EXEMPT_PATHS" => Some("/a:/b/".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, env).unwrap();
        assert!(!cfg.risk_gate.enabled);
        assert_eq!(cfg.risk_gate.level, RiskGateLevel::AllWrites);
        assert_eq!(cfg.risk_gate.exempt_paths, vec!["/a/".to_string(), "/b/".to_string()]);

        // Invalid values are reported like other invalid env vars.
        let env = |name: &str| (name == "OXSY_RISK_GATE").then(|| "maybe".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_RISK_GATE"), "{err}");
        let env = |name: &str| (name == "OXSY_RISK_GATE_LEVEL").then(|| "yolo".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_RISK_GATE_LEVEL"), "{err}");

        // An invalid level in a settings file is a parse error.
        let bad: Result<FileSettings, _> = serde_json::from_str(r#"{"risk_gate": {"level": "nope"}}"#);
        assert!(bad.is_err());

        // Resolving a config publishes the gate for PermissionChecker::new().
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(crate::permissions::default_risk_gate(), cfg.risk_gate);
    }

    #[test]
    fn permission_mode_and_hooks_env_overrides() {
        let env = |name: &str| match name {
            "OXSY_PERMISSION_MODE" => Some("accept_edits".to_string()),
            "OXSY_HOOKS" => Some("0".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, None, env).unwrap();
        assert_eq!(cfg.permission_mode, crate::permissions::PermissionMode::AcceptEdits);
        assert!(!cfg.hooks_enabled);

        let env = |name: &str| match name {
            "OXSY_PERMISSION_MODE" => Some("PLAN".to_string()),
            "OXSY_HOOKS" => Some("true".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, None, env).unwrap();
        assert_eq!(cfg.permission_mode, crate::permissions::PermissionMode::Plan);
        assert!(cfg.hooks_enabled);

        // An invalid mode is reported with the variable name and value.
        let env = |name: &str| (name == "OXSY_PERMISSION_MODE").then(|| "yolo".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("OXSY_PERMISSION_MODE"), "{msg}");
        assert!(msg.contains("yolo"), "{msg}");

        // An invalid OXSY_HOOKS boolean is reported too.
        let env = |name: &str| (name == "OXSY_HOOKS").then(|| "sometimes".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_HOOKS"), "{err}");
    }

    #[test]
    fn mcp_servers_load_from_settings_and_merge_layers() {
        let dir = std::env::temp_dir().join(format!("oxsy-config-mcp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let user_path = dir.join("user.json");
        std::fs::write(
            &user_path,
            r#"{
                "mcp_servers": {
                    "shared": {"command": "user-cmd", "args": ["--user"]},
                    "user-only": {"command": "python3", "args": ["server.py"], "env": {"TOKEN": "u"}}
                }
            }"#,
        )
        .unwrap();
        let project_path = dir.join("project.json");
        std::fs::write(
            &project_path,
            r#"{
                "mcp_servers": {
                    "shared": {"command": "project-cmd", "args": ["--project"], "env": {"MODE": "dev"}},
                    "remote": {"url": "https://example.invalid/mcp", "headers": {"X-Test": "1"}},
                    "local": {"command": "local-cmd"}
                },
                "mcp_timeout_ms": 12345
            }"#,
        )
        .unwrap();
        let user = read_settings_file(&user_path).unwrap().unwrap();
        let project = read_settings_file(&project_path).unwrap().unwrap();
        let cfg = Config::resolve(&dir, Some(&user), Some(&project), no_env).unwrap();

        assert_eq!(cfg.mcp_timeout_ms, 12_345);
        assert_eq!(cfg.mcp_servers.len(), 4);

        // Project layer overrides the user server with the same name and fills in `name`.
        let shared = &cfg.mcp_servers["shared"];
        assert_eq!(shared.name, "shared");
        assert_eq!(shared.command.as_deref(), Some("project-cmd"));
        assert_eq!(shared.args, vec!["--project"]);
        assert_eq!(shared.env.get("MODE").map(String::as_str), Some("dev"));

        let user_only = &cfg.mcp_servers["user-only"];
        assert_eq!(user_only.name, "user-only");
        assert_eq!(user_only.command.as_deref(), Some("python3"));
        assert_eq!(user_only.env.get("TOKEN").map(String::as_str), Some("u"));
        assert_eq!(user_only.transport_kind(), Ok(crate::mcp::McpTransportKind::Stdio));

        let remote = &cfg.mcp_servers["remote"];
        assert!(remote.is_remote());
        assert_eq!(remote.transport_kind(), Ok(crate::mcp::McpTransportKind::Http));
        assert!(remote.is_http());
        assert_eq!(remote.headers.get("X-Test").map(String::as_str), Some("1"));

        assert_eq!(cfg.mcp_servers["local"].args, Vec::<String>::new());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_timeout_env_overrides_settings_and_rejects_zero_or_garbage() {
        let project = FileSettings { mcp_timeout_ms: Some(5_000), ..FileSettings::default() };
        let env = |name: &str| (name == "OXSY_MCP_TIMEOUT_MS").then(|| "2500".to_string());
        let cfg = Config::resolve(Path::new("/tmp"), None, Some(&project), env).unwrap();
        assert_eq!(cfg.mcp_timeout_ms, 2_500);

        let env = |name: &str| (name == "OXSY_MCP_TIMEOUT_MS").then(|| "0".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_MCP_TIMEOUT_MS"), "{err}");

        let env = |name: &str| (name == "OXSY_MCP_TIMEOUT_MS").then(|| "soon".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_MCP_TIMEOUT_MS"), "{err}");

        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(cfg.mcp_timeout_ms, DEFAULT_MCP_TIMEOUT_MS);
        assert!(cfg.mcp_servers.is_empty());
    }

    #[test]
    fn oxsy_home_prefers_oxsy_home_env_then_home_dot_0xsy() {
        let home = Some(PathBuf::from("/home/tester"));
        assert_eq!(
            oxsy_home_from(&Some("/tmp/isolated-home".to_string()), home.clone()),
            Some(PathBuf::from("/tmp/isolated-home"))
        );
        assert_eq!(
            oxsy_home_from(&None, home.clone()),
            Some(PathBuf::from("/home/tester").join(".0xsy"))
        );
        assert_eq!(oxsy_home_from(&None, None), None);
        // A blank OXSY_HOME is treated as unset (see `env_non_blank`).
        assert_eq!(oxsy_home_from(&None, home), Some(PathBuf::from("/home/tester").join(".0xsy")));
    }

    #[test]
    fn tool_output_keep_files_and_session_dir_load_from_settings_and_env() {
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(cfg.tool_output_keep_files, 200);
        assert_eq!(cfg.tool_output_keep_files, DEFAULT_TOOL_OUTPUT_KEEP_FILES);
        assert_eq!(cfg.session_dir, None);
        assert!(!cfg.coordinator_mode, "coordinator mode defaults to false");

        let user = FileSettings {
            tool_output_keep_files: Some(50),
            session_dir: Some(PathBuf::from("/tmp/user-sessions")),
            ..FileSettings::default()
        };
        let project = FileSettings {
            tool_output_keep_files: Some(10),
            ..FileSettings::default()
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.tool_output_keep_files, 10);
        assert_eq!(cfg.session_dir.as_deref(), Some(Path::new("/tmp/user-sessions")));

        let env = |name: &str| match name {
            "OXSY_TOOL_OUTPUT_KEEP" => Some("0".to_string()),
            "OXSY_SESSION_DIR" => Some("/tmp/env-sessions".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), env).unwrap();
        assert_eq!(cfg.tool_output_keep_files, 0);
        assert_eq!(cfg.session_dir.as_deref(), Some(Path::new("/tmp/env-sessions")));

        let env = |name: &str| (name == "OXSY_TOOL_OUTPUT_KEEP").then(|| "lots".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_TOOL_OUTPUT_KEEP"), "{err}");

        // Settings file JSON keys are recognized.
        let dir = std::env::temp_dir().join(format!("oxsy-config-session-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"tool_output_keep_files":25,"session_dir":"/tmp/from-json"}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.tool_output_keep_files, Some(25));
        assert_eq!(parsed.session_dir.as_deref(), Some(Path::new("/tmp/from-json")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coordinator_mode_loads_from_settings_and_env() {
        // Settings file: project overrides user; env overrides settings.
        let user = FileSettings { coordinator_mode: Some(true), ..FileSettings::default() };
        let project = FileSettings { coordinator_mode: Some(false), ..FileSettings::default() };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), no_env).unwrap();
        assert!(!cfg.coordinator_mode, "project setting wins over user setting");

        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), None, no_env).unwrap();
        assert!(cfg.coordinator_mode, "user setting enables coordinator mode");

        let env = |name: &str| (name == "OXSY_COORDINATOR_MODE").then(|| "1".to_string());
        let cfg = Config::resolve(Path::new("/tmp/proj"), None, Some(&project), env).unwrap();
        assert!(cfg.coordinator_mode, "OXSY_COORDINATOR_MODE=1 enables coordinator mode");

        let env = |name: &str| (name == "OXSY_COORDINATOR_MODE").then(|| "off".to_string());
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), None, env).unwrap();
        assert!(!cfg.coordinator_mode, "OXSY_COORDINATOR_MODE=off disables coordinator mode");

        let env = |name: &str| (name == "OXSY_COORDINATOR_MODE").then(|| "sometimes".to_string());
        let err = Config::resolve(Path::new("/tmp/proj"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_COORDINATOR_MODE"), "{err}");

        // JSON key is recognized by the settings parser.
        let dir = std::env::temp_dir().join(format!("oxsy-config-coordinator-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"coordinator_mode":true}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.coordinator_mode, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engagement_mode_loads_from_settings_and_env() {
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(cfg.engagement_mode, EngagementMode::RedTeam, "default is red_team");

        let user = FileSettings { engagement_mode: Some(EngagementMode::Src), ..FileSettings::default() };
        let project = FileSettings { engagement_mode: Some(EngagementMode::RedTeam), ..FileSettings::default() };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.engagement_mode, EngagementMode::RedTeam, "project setting wins over user setting");
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), None, no_env).unwrap();
        assert_eq!(cfg.engagement_mode, EngagementMode::Src, "user setting enables SRC mode");

        let env = |name: &str| (name == "OXSY_ENGAGEMENT_MODE").then(|| "src".to_string());
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), env).unwrap();
        assert_eq!(cfg.engagement_mode, EngagementMode::Src, "env overrides settings");
        let env = |name: &str| (name == "OXSY_ENGAGEMENT_MODE").then(|| "RED-TEAM".to_string());
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), None, env).unwrap();
        assert_eq!(cfg.engagement_mode, EngagementMode::RedTeam, "aliases are tolerated");
        let env = |name: &str| (name == "OXSY_ENGAGEMENT_MODE").then(|| "bogus".to_string());
        let err = Config::resolve(Path::new("/tmp/proj"), None, None, env).unwrap_err();
        assert!(err.to_string().contains("OXSY_ENGAGEMENT_MODE"), "{err}");

        let dir = std::env::temp_dir().join(format!("oxsy-config-mode-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"engagement_mode":"src"}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.engagement_mode, Some(EngagementMode::Src));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reasoning_effort_defaults_validates_env_and_loads_from_settings() {
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(cfg.reasoning_effort.as_deref(), Some("none"));

        // Settings file: project overrides user; env overrides settings; case is normalized.
        let user = FileSettings { reasoning_effort: Some("low".into()), ..FileSettings::default() };
        let project = FileSettings { reasoning_effort: Some("HIGH".into()), ..FileSettings::default() };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.reasoning_effort.as_deref(), Some("high"));

        let env = |name: &str| (name == "OXSY_REASONING_EFFORT").then(|| "xhigh".to_string());
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), env).unwrap();
        assert_eq!(cfg.reasoning_effort.as_deref(), Some("xhigh"));

        let env = |name: &str| (name == "OXSY_REASONING_EFFORT").then(|| "max".to_string());
        let cfg = Config::resolve(Path::new("/tmp/proj"), None, None, env).unwrap();
        assert_eq!(cfg.reasoning_effort.as_deref(), Some("max"));

        // Invalid env value is reported with the variable name and value.
        let env = |name: &str| (name == "OXSY_REASONING_EFFORT").then(|| "turbo".to_string());
        let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("OXSY_REASONING_EFFORT"), "{msg}");
        assert!(msg.contains("turbo"), "{msg}");

        // Invalid settings file value is rejected as well.
        let bad = FileSettings { reasoning_effort: Some("extreme".into()), ..FileSettings::default() };
        let err = Config::resolve(Path::new("/tmp"), Some(&bad), None, no_env).unwrap_err();
        assert!(err.to_string().contains("reasoning_effort"), "{err}");

        // JSON key is recognized by the settings parser.
        let dir = std::env::temp_dir().join(format!("oxsy-config-effort-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(&path, r#"{"reasoning_effort":"medium"}"#).unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.reasoning_effort.as_deref(), Some("medium"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn browser_and_traffic_settings_and_env_merge() {
        let cfg = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert!(cfg.browser_enabled);
        assert!(cfg.browser_headless);
        assert_eq!(cfg.browser_dir, None);
        assert_eq!(cfg.browser_python, None);
        assert_eq!(cfg.browser_cdp_url, None);
        assert_eq!(cfg.browser_timeout_ms, 45_000);
        assert_eq!(cfg.browser_start_timeout_ms, 90_000);
        assert!(cfg.traffic_enabled);
        assert_eq!(cfg.traffic_max_entries, 2000);
        assert_eq!(cfg.traffic_max_body_bytes, 262_144);

        // Flat settings keys and nested objects both parse and merge.
        let json = r#"{
            "browser_enabled": true,
            "browser_dir": "/opt/oxsy-browser",
            "browser_python": "/opt/py/bin/python",
            "browser_headless": false,
            "browser_cdp_url": "http://127.0.0.1:9222",
            "browser_timeout_ms": 30000,
            "traffic_enabled": true,
            "traffic_max_entries": 50,
            "traffic_max_body_bytes": 1024,
            "traffic": {"max_entries": 60}
        }"#;
        let parsed: FileSettings = serde_json::from_str(json).unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), None, Some(&parsed), no_env).unwrap();
        assert_eq!(cfg.browser_dir.as_deref(), Some(Path::new("/opt/oxsy-browser")));
        assert_eq!(cfg.browser_python.as_deref(), Some(Path::new("/opt/py/bin/python")));
        assert!(!cfg.browser_headless);
        assert_eq!(cfg.browser_cdp_url.as_deref(), Some("http://127.0.0.1:9222"));
        assert_eq!(cfg.browser_timeout_ms, 30_000);
        assert_eq!(cfg.browser_start_timeout_ms, 60_000);
        assert_eq!(cfg.traffic_max_entries, 50, "flat key overrides nested object");
        assert_eq!(cfg.traffic_max_body_bytes, 1024);

        // Env overrides settings; invalid env numbers/booleans return InvalidEnv.
        let env = |name: &str| match name {
            "OXSY_BROWSER_ENABLED" => Some("0".into()),
            "OXSY_BROWSER_DIR" => Some("/env/browser".into()),
            "OXSY_BROWSER_PYTHON" => Some("/env/python".into()),
            "OXSY_BROWSER_HEADLESS" => Some("yes".into()),
            "OXSY_BROWSER_CDP_URL" => Some("http://127.0.0.1:9333".into()),
            "OXSY_BROWSER_TIMEOUT_MS" => Some("12000".into()),
            "OXSY_TRAFFIC_ENABLED" => Some("off".into()),
            "OXSY_TRAFFIC_MAX_ENTRIES" => Some("123".into()),
            "OXSY_TRAFFIC_MAX_BODY_BYTES" => Some("4096".into()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, Some(&parsed), env).unwrap();
        assert!(!cfg.browser_enabled);
        assert!(cfg.browser_headless);
        assert_eq!(cfg.browser_dir.as_deref(), Some(Path::new("/env/browser")));
        assert_eq!(cfg.browser_python.as_deref(), Some(Path::new("/env/python")));
        assert_eq!(cfg.browser_cdp_url.as_deref(), Some("http://127.0.0.1:9333"));
        assert_eq!(cfg.browser_timeout_ms, 12_000);
        assert_eq!(cfg.browser_start_timeout_ms, 24_000);
        assert!(!cfg.traffic_enabled);
        assert_eq!(cfg.traffic_max_entries, 123);
        assert_eq!(cfg.traffic_max_body_bytes, 4096);

        let bad = |name: &str| (name == "OXSY_TRAFFIC_MAX_ENTRIES").then(|| "many".to_string());
        assert!(Config::resolve(Path::new("/tmp"), None, None, bad).is_err());
    }

    #[test]
    fn llm_retry_and_fallback_settings_load_from_files_and_env() {
        let defaults = Config::resolve(Path::new("/tmp"), None, None, no_env).unwrap();
        assert_eq!(defaults.llm_max_retries, DEFAULT_LLM_MAX_RETRIES);
        assert_eq!(defaults.llm_retry_base_ms, DEFAULT_LLM_RETRY_BASE_MS);
        assert_eq!(defaults.llm_retry_max_ms, DEFAULT_LLM_RETRY_MAX_MS);
        assert!(defaults.llm_fallback_models.is_empty());
        assert!(!defaults.llm_retry_mid_stream);

        // Settings file values; project layer overrides user layer, invalid list entries trimmed.
        let user = FileSettings {
            llm_max_retries: Some(1),
            llm_retry_base_ms: Some(10),
            llm_retry_max_ms: Some(100),
            llm_fallback_models: Some(vec![" user-a ".into(), "user-b".into()]),
            llm_retry_mid_stream: Some(true),
            ..FileSettings::default()
        };
        let project = FileSettings {
            llm_max_retries: Some(2),
            llm_retry_base_ms: Some(20),
            llm_retry_max_ms: Some(200),
            llm_fallback_models: Some(vec![" proj-a ".into(), "  ".into(), "proj-b".into()]),
            llm_retry_mid_stream: Some(false),
            ..FileSettings::default()
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), no_env).unwrap();
        assert_eq!(cfg.llm_max_retries, 2);
        assert_eq!(cfg.llm_retry_base_ms, 20);
        assert_eq!(cfg.llm_retry_max_ms, 200);
        assert_eq!(cfg.llm_fallback_models, vec!["proj-a".to_string(), "proj-b".to_string()]);
        assert!(!cfg.llm_retry_mid_stream);

        // Environment overrides settings; fallback models are comma-separated.
        let env = |name: &str| match name {
            "OXSY_LLM_MAX_RETRIES" => Some("0".to_string()),
            "OXSY_LLM_RETRY_BASE_MS" => Some("5".to_string()),
            "OXSY_LLM_RETRY_MAX_MS" => Some("50".to_string()),
            other if other == llm_fallback_models_env_name() => {
                Some(" env-a , ,env-b ".to_string())
            }
            "OXSY_LLM_RETRY_MID_STREAM" => Some("yes".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), env).unwrap();
        assert_eq!(cfg.llm_max_retries, 0);
        assert_eq!(cfg.llm_retry_base_ms, 5);
        assert_eq!(cfg.llm_retry_max_ms, 50);
        assert_eq!(cfg.llm_fallback_models, vec!["env-a".to_string(), "env-b".to_string()]);
        assert!(cfg.llm_retry_mid_stream);

        // Invalid numeric env values are rejected.
        for (name, value) in [
            ("OXSY_LLM_MAX_RETRIES", "many"),
            ("OXSY_LLM_RETRY_BASE_MS", "-1"),
            ("OXSY_LLM_RETRY_MAX_MS", "soon"),
            ("OXSY_LLM_RETRY_MID_STREAM", "sometimes"),
        ] {
            let env = |key: &str| (key == name).then(|| value.to_string());
            let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
            assert!(err.to_string().contains(name), "{name}: {err}");
        }

        // JSON keys parse from a settings file.
        let dir = std::env::temp_dir().join(format!("oxsy-config-llm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        std::fs::write(
            &path,
            r#"{"llm_max_retries":3,"llm_retry_base_ms":25,"llm_retry_max_ms":250,"llm_fallback_models":["a","b"],"llm_retry_mid_stream":true}"#,
        )
        .unwrap();
        let parsed = read_settings_file(&path).unwrap().unwrap();
        assert_eq!(parsed.llm_max_retries, Some(3));
        assert_eq!(parsed.llm_retry_base_ms, Some(25));
        assert_eq!(parsed.llm_retry_max_ms, Some(250));
        assert_eq!(parsed.llm_fallback_models, Some(vec!["a".to_string(), "b".to_string()]));
        assert_eq!(parsed.llm_retry_mid_stream, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn openai_settings_and_anthropic_credentials_stay_isolated() {
        let user = FileSettings {
            openai_base_url: Some(" http://user-openai/v1 ".into()),
            openai_api_key: Some(" sk-user-openai ".into()),
            ..FileSettings::default()
        };
        let project = FileSettings {
            openai_base_url: Some("http://project-openai/v1".into()),
            openai_api_key: None,
            ..FileSettings::default()
        };
        let anthropic_env = |name: &str| match name {
            "ANTHROPIC_BASE_URL" => Some("http://anthropic/v1".into()),
            "ANTHROPIC_API_KEY" => Some(" sk-anthropic ".into()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), anthropic_env)
            .unwrap();
        assert_eq!(cfg.base_url.as_deref(), Some("http://anthropic/v1"));
        assert_eq!(cfg.api_key.as_deref(), Some("sk-anthropic"));
        assert_eq!(cfg.openai_base_url.as_deref(), Some("http://project-openai/v1"));
        assert_eq!(cfg.openai_api_key.as_deref(), Some("sk-user-openai"));

        // OPENAI_* env overrides OpenAI settings and does not touch the Anthropic channel.
        let openai_env = |name: &str| match name {
            "OPENAI_BASE_URL" => Some(" http://env-openai/v1 ".into()),
            "OPENAI_API_KEY" => Some(" sk-env-openai ".into()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp/proj"), Some(&user), Some(&project), openai_env)
            .unwrap();
        assert_eq!(cfg.openai_base_url.as_deref(), Some("http://env-openai/v1"));
        assert_eq!(cfg.openai_api_key.as_deref(), Some("sk-env-openai"));
        assert_eq!(cfg.base_url, None, "ANTHROPIC_BASE_URL must not come from OPENAI_BASE_URL");
        assert_eq!(cfg.api_key, None, "ANTHROPIC_API_KEY must not come from OPENAI_API_KEY");

        // Only ANTHROPIC_* env: OpenAI fields stay unset (never inherit Anthropic credentials).
        let only_anthropic = |name: &str| {
            (name == "ANTHROPIC_API_KEY").then(|| "sk-ant-only".to_string())
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, None, only_anthropic).unwrap();
        assert_eq!(cfg.api_key.as_deref(), Some("sk-ant-only"));
        assert_eq!(cfg.openai_api_key, None);
        assert_eq!(cfg.openai_base_url, None);

        // Both channels set together stay separate.
        let both = |name: &str| match name {
            "OXSY_BASE_URL" => Some("http://oxsy-anth/v1".into()),
            "ANTHROPIC_API_KEY" => Some("sk-ant-both".into()),
            "OPENAI_BASE_URL" => Some("http://openai-both/v1".into()),
            "OPENAI_API_KEY" => Some("sk-openai-both".into()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, None, both).unwrap();
        assert_eq!(cfg.base_url.as_deref(), Some("http://oxsy-anth/v1"));
        assert_eq!(cfg.api_key.as_deref(), Some("sk-ant-both"));
        assert_eq!(cfg.openai_base_url.as_deref(), Some("http://openai-both/v1"));
        assert_eq!(cfg.openai_api_key.as_deref(), Some("sk-openai-both"));

        // OpenAI-specific JSON keys parse from a settings file.
        let parsed: FileSettings = serde_json::from_str(
            r#"{"openai_base_url":"http://json-openai/v1","openai_api_key":"sk-json"}"#,
        )
        .unwrap();
        assert_eq!(parsed.openai_base_url.as_deref(), Some("http://json-openai/v1"));
        assert_eq!(parsed.openai_api_key.as_deref(), Some("sk-json"));
    }

    #[test]
    fn numeric_settings_and_env_values_are_range_checked() {
        let setting_cases: Vec<(&str, serde_json::Value, &str)> = vec![
            ("max_turns=0", serde_json::json!({"max_turns": 0}), "max_turns"),
            ("bash_timeout_ms=0", serde_json::json!({"bash_timeout_ms": 0}), "bash_timeout_ms"),
            ("max_tokens=0", serde_json::json!({"max_tokens": 0}), "max_tokens"),
            ("max_tokens<0", serde_json::json!({"max_tokens": -10}), "max_tokens"),
            (
                "max_result_size_chars=999",
                serde_json::json!({"max_result_size_chars": 999}),
                "max_result_size_chars",
            ),
            (
                "auto_compact_threshold_tokens=999",
                serde_json::json!({"auto_compact_threshold_tokens": 999}),
                "auto_compact_threshold_tokens",
            ),
            ("llm_max_retries=21", serde_json::json!({"llm_max_retries": 21}), "llm_max_retries"),
            ("mcp_timeout_ms=0", serde_json::json!({"mcp_timeout_ms": 0}), "mcp_timeout_ms"),
        ];
        for (label, value, expected_key) in setting_cases {
            let layer: FileSettings =
                serde_json::from_value(value).unwrap_or_else(|err| panic!("{label}: {err}"));
            let err = Config::resolve(Path::new("/tmp"), None, Some(&layer), no_env).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains(expected_key), "{label}: {msg}");
            assert!(matches!(err, ConfigError::InvalidSetting { .. }), "{label}: {err}");
        }

        // Boundary values are accepted.
        let boundary: FileSettings = serde_json::from_value(serde_json::json!({
            "max_turns": 1,
            "bash_timeout_ms": 1,
            "max_tokens": 1,
            "max_result_size_chars": 1000,
            "auto_compact_threshold_tokens": 1000,
            "llm_max_retries": 20,
            "microcompact_keep_tool_results": 0,
            "skill_listing_char_budget": 0,
            "async_task_wait_timeout_ms": 0,
            "mcp_timeout_ms": 1
        }))
        .unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), None, Some(&boundary), no_env).unwrap();
        assert_eq!(cfg.max_turns, 1);
        assert_eq!(cfg.bash_timeout_ms, 1);
        assert_eq!(cfg.max_tokens, 1);
        assert_eq!(cfg.max_result_size_chars, 1_000);
        assert_eq!(cfg.auto_compact_threshold_tokens, 1_000);
        assert_eq!(cfg.llm_max_retries, 20);
        assert_eq!(cfg.microcompact_keep_tool_results, 0);
        assert_eq!(cfg.skill_listing_char_budget, 0);
        assert_eq!(cfg.async_task_wait_timeout_ms, 0);
        assert_eq!(cfg.mcp_timeout_ms, 1);

        let env_cases = [
            ("OXSY_MAX_TURNS", "0"),
            ("OXSY_BASH_TIMEOUT_MS", "0"),
            ("OXSY_MAX_TOKENS", "0"),
            ("OXSY_MAX_TOKENS", "-5"),
            ("OXSY_MAX_RESULT_CHARS", "999"),
            ("OXSY_AUTO_COMPACT_THRESHOLD", "999"),
            ("OXSY_LLM_MAX_RETRIES", "21"),
            ("OXSY_MICROCOMPACT_KEEP", "-1"),
            ("OXSY_SKILL_LISTING_BUDGET", "-1"),
            ("OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS", "-1"),
            ("OXSY_MAX_TURNS", "many"),
            ("OXSY_LLM_MAX_RETRIES", "many"),
        ];
        for (name, value) in env_cases {
            let env = |key: &str| (key == name).then(|| value.to_string());
            let err = Config::resolve(Path::new("/tmp"), None, None, env).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains(name), "{name}={value}: {msg}");
            assert!(matches!(err, ConfigError::InvalidEnv { .. }), "{name}={value}: {err}");
        }

        // Valid env boundary values are accepted.
        let env = |name: &str| match name {
            "OXSY_MAX_TURNS" => Some("1".to_string()),
            "OXSY_BASH_TIMEOUT_MS" => Some("1".to_string()),
            "OXSY_MAX_TOKENS" => Some("1".to_string()),
            "OXSY_MAX_RESULT_CHARS" => Some("1000".to_string()),
            "OXSY_AUTO_COMPACT_THRESHOLD" => Some("1000".to_string()),
            "OXSY_LLM_MAX_RETRIES" => Some("20".to_string()),
            "OXSY_MICROCOMPACT_KEEP" => Some("0".to_string()),
            "OXSY_SKILL_LISTING_BUDGET" => Some("0".to_string()),
            "OXSY_ASYNC_TASK_WAIT_TIMEOUT_MS" => Some("0".to_string()),
            _ => None,
        };
        let cfg = Config::resolve(Path::new("/tmp"), None, None, env).unwrap();
        assert_eq!(cfg.max_turns, 1);
        assert_eq!(cfg.bash_timeout_ms, 1);
        assert_eq!(cfg.max_tokens, 1);
        assert_eq!(cfg.max_result_size_chars, 1_000);
        assert_eq!(cfg.auto_compact_threshold_tokens, 1_000);
        assert_eq!(cfg.llm_max_retries, 20);
        assert_eq!(cfg.microcompact_keep_tool_results, 0);
        assert_eq!(cfg.skill_listing_char_budget, 0);
        assert_eq!(cfg.async_task_wait_timeout_ms, 0);
    }

    #[test]
    fn resolve_merges_provider_and_validates_retry_cross_field() {
        let user: FileSettings = serde_json::from_str(r#"{"provider":"openai"}"#).unwrap();
        let project: FileSettings =
            serde_json::from_str(r#"{"provider":"anthropic","llm_retry_base_ms":900,"llm_retry_max_ms":100}"#)
                .unwrap();
        // Project beats user, and base > max is rejected by the cross-field check.
        let err = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), |_| None)
            .unwrap_err();
        assert!(err.to_string().contains("llm_retry_base_ms"), "{err}");

        let project_ok: FileSettings =
            serde_json::from_str(r#"{"llm_retry_base_ms":50,"llm_retry_max_ms":500}"#).unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project_ok), |_| None).unwrap();
        assert_eq!(cfg.provider.as_deref(), Some("openai"));
        // Env OXSY_PROVIDER beats file layers.
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project_ok), |name| {
            (name == "OXSY_PROVIDER").then(|| "Anthropic".to_string())
        })
        .unwrap();
        assert_eq!(cfg.provider.as_deref(), Some("anthropic"));
        // Invalid provider value in a layer is rejected.
        let bad: FileSettings = serde_json::from_str(r#"{"provider":"gemini"}"#).unwrap();
        let err = Config::resolve(Path::new("/tmp"), Some(&bad), None, |_| None).unwrap_err();
        assert!(err.to_string().contains("provider"), "{err}");
        // Invalid OXSY_PROVIDER env is ignored for backward compatibility.
        let cfg = Config::resolve(Path::new("/tmp"), None, None, |name| {
            (name == "OXSY_PROVIDER").then(|| "bogus".to_string())
        })
        .unwrap();
        assert!(cfg.provider.is_none());

        // validate_effective rejects invalid effective values including retry ordering.
        let mut invalid = Config::default();
        invalid.max_turns = 0;
        assert!(invalid.validate_effective().is_err());
        let mut invalid = Config::default();
        invalid.bash_timeout_ms = 0;
        assert!(invalid.validate_effective().is_err());
        let mut invalid = Config::default();
        invalid.max_tokens = -1;
        assert!(invalid.validate_effective().is_err());
        let mut invalid = Config::default();
        invalid.llm_retry_base_ms = 5_000;
        invalid.llm_retry_max_ms = 100;
        assert!(invalid.validate_effective().is_err());
        let mut invalid = Config::default();
        invalid.provider = Some("bogus".into());
        assert!(invalid.validate_effective().is_err());
        assert!(Config::default().validate_effective().is_ok());
    }


    #[test]
    fn log_retention_days_settings_and_env() {
        assert_eq!(DEFAULT_LOG_RETENTION_DAYS, 30);
        assert_eq!(Config::default().log_retention_days, 30);
        let user: FileSettings =
            serde_json::from_str(r#"{"log_retention_days": 45}"#)
                .unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), None, |_| None).unwrap();
        assert_eq!(cfg.log_retention_days, 45);
        let project: FileSettings =
            serde_json::from_str(r#"{"log_retention_days": 60}"#)
                .unwrap();
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), |_| None).unwrap();
        assert_eq!(cfg.log_retention_days, 60, "project overrides user");
        let cfg = Config::resolve(Path::new("/tmp"), Some(&user), Some(&project), |name| {
            (name == "OXSY_LOG_RETENTION_DAYS").then(|| "15".to_string())
        })
        .unwrap();
        assert_eq!(cfg.log_retention_days, 15, "env overrides settings");
        let bad: FileSettings = serde_json::from_str(r#"{"log_retention_days": 0}"#).unwrap();
        assert!(Config::resolve(Path::new("/tmp"), Some(&bad), None, |_| None).is_err());
        assert!(
            Config::resolve(Path::new("/tmp"), None, None, |name| {
                (name == "OXSY_LOG_RETENTION_DAYS").then(|| "0".to_string())
            })
            .is_err()
        );
        let mut invalid = Config::default();
        invalid.log_retention_days = 0;
        assert!(invalid.validate_effective().is_err());
    }
}

#[cfg(test)]
mod recon_base_url_tests {
    use super::*;

    #[test]
    fn normalize_recon_base_url_blocks_reserved_and_special_ranges() {
        for blocked in [
            "http://0.0.0.0:18090",
            "http://0.1.2.3:18090",
            "http://100.64.0.1:18090",
            "http://100.100.100.200:18090",
            "http://169.254.169.254:18090",
            "http://192.0.0.1:18090",
            "http://192.0.2.10:18090",
            "http://198.18.0.1:18090",
            "http://198.19.255.254:18090",
            "http://198.51.100.7:18090",
            "http://203.0.113.5:18090",
            "http://224.0.0.1:18090",
            "http://240.0.0.1:18090",
            "http://255.255.255.255:18090",
            "http://[::]:18090",
            "http://[fe80::1]:18090",
            "http://[ff02::1]:18090",
            "http://[fd00:ec2::254]:18090",
            "http://[::ffff:169.254.169.254]:18090",
            "http://[::ffff:100.100.100.200]:18090",
            // Decimal IPv4 literal form of 169.254.169.254.
            "http://2852039166:18090",
        ] {
            let err = normalize_recon_base_url(blocked).unwrap_err();
            assert!(
                err.contains("must not target"),
                "{blocked}: expected blocked-range error, got {err}"
            );
        }
    }

    #[test]
    fn normalize_recon_base_url_allows_loopback_and_private_intranet_targets() {
        for allowed in [
            "http://127.0.0.1:18090",
            "http://[::1]:18090",
            "http://[::ffff:127.0.0.1]:18090",
            "http://10.0.0.5:18090",
            "http://172.16.0.5:18090",
            "http://192.168.1.20:18090",
            "http://[fc00::1]:18090",
            "http://[fd12:3456::1]:18090",
            "http://localhost:18090",
            "http://recon.test:18090",
            "http://127.0.0.1.nip.io:18090",
        ] {
            assert!(
                normalize_recon_base_url(allowed).is_ok(),
                "{allowed} should pass literal validation"
            );
        }
    }

    #[test]
    fn normalize_recon_base_url_rejects_metadata_hostnames_with_trailing_dot_and_mixed_case() {
        for blocked in [
            "http://metadata:18090",
            "http://metadata.:18090",
            "http://METADATA:18090",
            "http://metadata.google.internal:18090",
            "http://metadata.google.internal.:18090",
            "http://Metadata.Google.Internal:18090",
        ] {
            let err = normalize_recon_base_url(blocked).unwrap_err();
            assert!(err.contains("metadata"), "{blocked}: {err}");
        }
    }

    #[test]
    fn recon_url_ip_blocked_handles_ipv4_mapped_and_ipv6_classes() {
        use std::net::IpAddr;
        for blocked in [
            "169.254.169.254",
            "100.100.100.200",
            "100.127.255.255",
            "192.0.0.9",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            // IPv4-mapped loopback normalizes to allowed loopback.
            let expected = blocked != "::ffff:127.0.0.1";
            assert_eq!(recon_url_ip_blocked(ip), expected, "{blocked}");
        }
        for allowed in ["127.0.0.1", "10.0.0.1", "172.31.255.254", "192.168.1.1", "::1", "fc00::1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!recon_url_ip_blocked(ip), "{allowed}");
        }
    }
}
