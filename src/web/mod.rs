//! Web chat UI backend: static frontend serving + HTTP/SSE API over the agent loop.
//!
//! `oxsy web` starts a local axum server (default `127.0.0.1:8080`) exposing:
//!
//! * `GET /api/meta` — model, cwd, permission mode, tools, skills and agents;
//! * `GET /api/sessions`, `POST /api/sessions` — list / create sessions;
//! * `GET /api/sessions/{id}`, `DELETE /api/sessions/{id}` — inspect / delete a session;
//! * `POST /api/sessions/{id}/messages` — deliver a user message (`queue` / `interrupt`,
//!   idle sessions start immediately); returns `{"accepted": "started" | "queued"}` JSON;
//! * `POST /api/sessions/{id}/abort` — cooperatively cancel the current run (also cancels
//!   any pending permission approval);
//! * `POST /api/sessions/{id}/permission` — resolve a pending interactive permission request
//!   (`{"request_id": "...", "decision": "allow" | "allow_session" | "deny"}`; 404 for
//!   unknown/other-session ids, 409 when expired/already resolved/cancelled) whose
//!   `permission_request` event was published on the session SSE stream;
//! * `GET /api/sessions/{id}/events` — session-level SSE across runs (`?since=<seq>` replay);
//!   deleting a session cancels its background tasks and drops queued work/attachments so
//!   nothing auto-continues or emits events for a removed session;
//! * `GET /api/sessions/{id}/tasks` — list the session slot's background tasks (visible while
//!   a run is in progress and across turns);
//! * `POST /api/sessions/{id}/tasks/{task_id}/stop` — stop one background task;
//! * `GET /api/agents/{agent_id}/transcript` — read a persisted subagent transcript (`.jsonl`)
//!   and its metadata (`.json`).
//! * `GET /api/browser/status` — cached browser sidecar status (never launches Chrome).
//! * `GET /api/tool-files/browser/{filename}` — serve browser screenshots from `screenshot_dir`.
//! * `GET /api/traffic`, `GET /api/traffic/{id}`, `DELETE /api/traffic`,
//!   `GET /api/traffic/stream` — captured browser network traffic (Burp-style panel).
//! * `GET /api/mcp/servers`, `POST /api/mcp/servers/{name}/reconnect`,
//!   `POST /api/mcp/servers/{name}/toggle` — MCP server runtime status & management.
//!
//! Cross-origin protection replaces permissive CORS: same-origin requests (Origin matches the
//! `Host` header, with localhost/127.0.0.1/::1 equivalent on the same port) and requests with
//! no `Origin` header are allowed; comma-separated allow-listed origins come from
//! `OXSY_CORS_ORIGINS` (and receive CORS headers, including OPTIONS preflight); every other
//! cross-origin request is rejected with `403 {"error":"cross-origin request rejected"}`.
//!
//! Web access token authentication is optional by default (`OXSY_WEB_TOKEN` or
//! `<OXSY_HOME>/web-token` enables it) and forced by `--require-token` /
//! `OXSY_WEB_REQUIRE_TOKEN=1` (a missing token is generated, written to
//! `<OXSY_HOME>/web-token` with mode 0600 and printed once). Tokens are accepted via
//! `Authorization: Bearer`, `X-OXSY-Token`, `?token=` or the `oxsy_token` cookie; a valid
//! `?token=` on any page (e.g. `/?token=...`) sets `oxsy_token=<token>; HttpOnly;
//! SameSite=Strict; Path=/` so subsequent same-origin fetches authenticate unchanged.
//! `/api/health*` and OPTIONS preflight are exempt from the token check.
//!
//! Static files come from `--static-dir`, then `OXSY_WEB_DIR`, then `./web/out`. Unknown
//! paths fall back to `index.html` (client-side routing). When the directory does not exist
//! `/` answers with a short plain-text hint instead of an error.

pub mod api;
mod attachment_api;
mod blackboard_api;
pub(crate) mod browser_api;
mod config_api;
mod files_api;
pub mod events;
mod intercepts_api;
mod logs_api;
pub mod mcp_api;
pub mod project_api;
pub(crate) mod runner;
pub mod session_api;
#[cfg(test)]
mod tests;
pub(crate) mod traffic_api;
pub(crate) mod tasks_api;
pub mod usage_api;
pub(crate) mod vuln_api;
#[cfg(test)]
mod traffic_tests;
#[cfg(test)]
mod batch_b_tests;

pub use events::SessionEvents;

use crate::agents::runtime::default_transcript_dir;
use crate::browser::BrowserPool;
use crate::config::Config;
use crate::core::AgentContext;
use crate::mcp::McpManager;
use crate::providers::{LlmFactory, LlmProvider, ModelCatalogEntry, ensure_configured_model};
use crate::session;
use crate::tasks::TaskRegistry;
use crate::tools::ToolRegistry;
use crate::traffic::{TrafficConfig, TrafficStore, default_traffic_persist_path};
use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use clap::Args;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use tokio::sync::Mutex as AsyncMutex;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeader;

/// Default bind host for `oxsy web`.
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Default bind port for `oxsy web`.
pub const DEFAULT_PORT: u16 = 8080;
/// Environment variable that overrides the static frontend directory.
pub const WEB_DIR_ENV: &str = "OXSY_WEB_DIR";
/// Environment variable holding a comma-separated allow-list of full origins for CORS
/// (e.g. `http://localhost:3000`). Empty/unset means no cross-origin access and no CORS headers.
pub const CORS_ORIGINS_ENV: &str = "OXSY_CORS_ORIGINS";
/// Environment variable holding an optional web access token. When non-empty (or when
/// `<OXSY_HOME>/web-token` exists), every `/api/*` request must present it via
/// `Authorization: Bearer <token>`, `X-OXSY-Token: <token>`, the `token` query parameter, or
/// the `oxsy_token` cookie set after a browser `?token=` login.
pub const WEB_TOKEN_ENV: &str = "OXSY_WEB_TOKEN";
/// Environment variable forcing token authentication (`1` / `true` / `yes` / `on`). When set
/// (or `--require-token` is passed) a missing token is generated, persisted to
/// `<OXSY_HOME>/web-token` with mode 0600 and printed once at startup.
pub const WEB_REQUIRE_TOKEN_ENV: &str = "OXSY_WEB_REQUIRE_TOKEN";
/// File name inside `OXSY_HOME` holding the optional web access token.
pub const WEB_TOKEN_FILE_NAME: &str = "web-token";
/// Cookie set after a browser authenticates with `?token=<token>` (HttpOnly, SameSite=Strict,
/// Path=/), so subsequent same-origin fetches authenticate without frontend changes.
pub const WEB_TOKEN_COOKIE_NAME: &str = "oxsy_token";
/// Default static directory (relative to the process working directory).
pub const DEFAULT_STATIC_DIR: &str = "./web/out";

/// CLI arguments for the `web` subcommand.
#[derive(Args, Debug, Clone)]
pub struct WebArgs {
    /// Host address to bind (default: 127.0.0.1).
    #[arg(long, default_value = DEFAULT_HOST, value_name = "HOST")]
    pub host: String,

    /// Port to listen on (default: 8080).
    #[arg(long, default_value_t = DEFAULT_PORT, value_name = "PORT")]
    pub port: u16,

    /// Directory with the built frontend static files (overrides OXSY_WEB_DIR and ./web/out).
    #[arg(long = "static-dir", value_name = "DIR")]
    pub static_dir: Option<PathBuf>,

    /// Require web access token authentication. When no token is configured via
    /// `OXSY_WEB_TOKEN` or `<OXSY_HOME>/web-token`, a random token is generated, written to
    /// `<OXSY_HOME>/web-token` with mode 0600 and printed at startup. Also enabled by
    /// `OXSY_WEB_REQUIRE_TOKEN=1`.
    #[arg(long = "require-token")]
    pub require_token: bool,
}

/// Marker file in the session directory recording that the one-time legacy project-data
/// backfill (vulnerabilities / traffic / sitemap sites) has completed.
pub(crate) const PROJECT_DATA_MIGRATION_FILE: &str = "project_data_migration.json";
const PROJECT_DATA_MIGRATION_VERSION: u64 = 1;

fn project_data_migration_path(session_dir: &Path) -> PathBuf {
    session_dir.join(PROJECT_DATA_MIGRATION_FILE)
}

/// Whether the one-time project-data migration already ran for `session_dir`.
fn project_data_migrated(session_dir: &Path) -> bool {
    let Ok(raw) = std::fs::read(project_data_migration_path(session_dir)) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value.get("data_migrated").and_then(serde_json::Value::as_u64))
        .is_some_and(|version| version >= PROJECT_DATA_MIGRATION_VERSION)
}

fn mark_project_data_migrated(session_dir: &Path) {
    let path = project_data_migration_path(session_dir);
    if let Some(parent) = path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            tracing::warn!(path = %parent.display(), %err, "failed to create migration marker directory");
            return;
        }
    }
    let migrated_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0);
    let payload = serde_json::json!({
        "data_migrated": PROJECT_DATA_MIGRATION_VERSION,
        "migrated_at_ms": migrated_at_ms,
    });
    match serde_json::to_vec_pretty(&payload) {
        Ok(bytes) => {
            if let Err(err) = crate::attachments::atomic_write(&path, &bytes) {
                tracing::warn!(path = %path.display(), %err, "failed to persist project data migration marker");
            }
        }
        Err(err) => tracing::warn!(%err, "failed to serialize project data migration marker"),
    }
}

/// Strictly resolve the owning project for `session_id`: only an existing session meta whose
/// `project_id` points at an existing project counts. Missing sessions and missing/dangling
/// project ids return `None` (unattributed) — never the default project.
fn session_project_strict(
    projects: &crate::projects::ProjectStore,
    session_dir: &Path,
    session_id: &str,
) -> Option<String> {
    let meta = crate::session_meta::load(session_dir, session_id)?;
    let project_id = meta.project_id?;
    if projects.get(&project_id).is_some() {
        Some(project_id)
    } else {
        None
    }
}

/// Shared state for all HTTP handlers.
pub struct WebState {
    /// Effective runtime configuration (never exposed wholesale to clients). Guarded by a
    /// `RwLock` so `PUT /api/config` can hot-update whitelisted fields for subsequent runs.
    pub config: Arc<RwLock<Config>>,
    /// Configuration resolved once at startup (used to decide whether the shared `llm`
    /// provider still matches the runtime configuration after a hot model update).
    pub(crate) startup_config: Config,
    /// Agent working directory.
    pub cwd: PathBuf,
    /// Resolved directory holding session transcripts.
    pub session_dir: PathBuf,
    /// Model provider shared by every session slot.
    pub llm: Arc<dyn LlmProvider>,
    /// Tool registry shared by every session slot.
    pub tools: Arc<ToolRegistry>,
    /// Connected MCP manager (instructions + tools already registered in `tools`).
    pub mcp: Arc<McpManager>,
    /// Per-session runtime slots (kept across turns so conversation state survives).
    pub sessions: Mutex<HashMap<String, Arc<SessionSlot>>>,
    /// Directory with the built frontend (`None` when serving without static files).
    pub static_dir: Option<PathBuf>,
    /// Model catalog fetched from the gateway at startup (empty when the fetch failed).
    /// `GET /api/meta` always adds the configured model when it is absent.
    pub models: Vec<ModelCatalogEntry>,
    /// Optional provider factory overriding the context's own factory (tests inject a fake
    /// provider here so model switches do not build a real HTTP client).
    pub llm_factory: Option<LlmFactory>,
    /// Optional override for the subagent transcript directory served by
    /// `GET /api/agents/{agent_id}/transcript` (tests / custom deployments). `None` resolves
    /// `agents::runtime::default_transcript_dir()` at request time (honors `OXSY_HOME`).
    pub transcript_dir: Option<PathBuf>,
    /// Browser instance pool shared by `browser` tool and `/api/browser/*` endpoints. Created
    /// for every `oxsy web` run; lazy — instances do not launch anything until first used.
    pub browser_pool: Arc<BrowserPool>,
    /// Shared traffic store (`GET /api/traffic*`); identical to `browser.traffic_store()`.
    pub traffic: Arc<TrafficStore>,
    /// Directory served by `GET /api/tool-files/browser/{filename}` (same source of truth as
    /// `browser.screenshot_dir()` — where sidecar `start` writes screenshots).
    pub browser_files_dir: PathBuf,
    /// Project metadata store (`<session_dir>/projects.json`), initialized with a default
    /// project and migrated legacy sessions in [`WebState::new`].
    pub projects: Arc<crate::projects::ProjectStore>,
    /// Token usage ledger (`<session_dir>/usage/usage.jsonl`) served by `/api/usage/*`.
    pub usage: Arc<crate::usage::UsageStore>,
    /// Bind host passed to `run_web` (e.g. `127.0.0.1`). When it is a loopback address the CORS
    /// guard also rejects requests whose `Host` header is not a loopback name, defeating DNS
    /// rebinding (`Host: evil.example` resolving to 127.0.0.1). `None` disables the check
    /// (unit tests that send relative-URI requests without a `Host` header).
    pub bind_host: Option<String>,
    /// Pending interactive permission approvals (`Ask` decisions in non-bypass modes). The
    /// per-session [`runner::WebApprovalPrompter`] publishes `permission_request` SSE events
    /// and waits here; `POST /api/sessions/{id}/permission` resolves them.
    pub approvals: Arc<crate::permissions::ApprovalBroker>,
    /// Log center store (`<OXSY_HOME>/logs` in production; tests inject an isolated store).
    pub logs: Arc<crate::logs::LogStore>,
    /// Per-project container environment manager (Docker lifecycle, network rules, builds).
    pub project_env: Arc<crate::project_env::ProjectEnvManager>,
}

impl WebState {
    /// Build the shared state from the resolved configuration and shared agent resources.
    pub fn new(
        config: Config,
        llm: Arc<dyn LlmProvider>,
        tools: Arc<ToolRegistry>,
        mcp: Arc<McpManager>,
        static_dir: Option<PathBuf>,
    ) -> Self {
        let startup_config = config.clone();
        let cwd = config.cwd.clone();
        let session_dir = config
            .session_dir
            .clone()
            .unwrap_or_else(session::default_session_dir);
        let project_env = Arc::new(crate::project_env::ProjectEnvManager::new(
            crate::project_env::ProjectEnvConfig::from_app_config(&config, &session_dir),
        ));
        let mut traffic_store = TrafficStore::new(TrafficConfig::from_config(&config));
        if config.traffic_persist {
            traffic_store = traffic_store.with_persist_path(default_traffic_persist_path());
        }
        let traffic = Arc::new(traffic_store);
        let browser_pool = Arc::new(BrowserPool::from_config(&config, Arc::clone(&traffic), static_dir.clone()));
        let browser_files_dir = browser_pool.screenshots_root().to_path_buf();
        // Bind tool registry (and tool_output_dir) to this WebState's pool + traffic store.
        crate::browser::bind_pool_to_tools(&tools, &browser_pool);
        // Project metadata lives under the session directory so temp session dirs isolate
        // tests and the production default is `~/.0xsy/sessions/projects.json`.
        let projects = Arc::new(crate::projects::ProjectStore::open(&session_dir));
        match projects.ensure_initialized_opt(&cwd) {
            Ok(Some(_)) => {}
            Ok(None) => {
                tracing::info!("projects.json is intentionally empty; keeping zero projects");
            }
            Err(err) => tracing::warn!(%err, "failed to initialize default project"),
        }
        let report = crate::projects::migrate_legacy_sessions(&projects, &session_dir, &cwd);
        if report.scanned > 0 || report.failed > 0 {
            tracing::info!(
                scanned = report.scanned,
                migrated = report.migrated,
                failed = report.failed,
                "legacy session project migration finished"
            );
        }
        // Usage ledger lives under the session directory (`usage/usage.jsonl`), so temp
        // session dirs isolate tests and the production default is
        // `~/.0xsy/sessions/usage/usage.jsonl`.
        let usage = crate::usage::UsageStore::open(crate::usage::usage_file_path(&session_dir));
        let state = Self {
            config: Arc::new(RwLock::new(config)),
            startup_config,
            cwd,
            session_dir,
            llm,
            tools,
            mcp,
            sessions: Mutex::new(HashMap::new()),
            static_dir,
            models: Vec::new(),
            llm_factory: None,
            transcript_dir: None,
            browser_pool,
            traffic,
            browser_files_dir,
            projects,
            usage,
            bind_host: None,
            approvals: Arc::new(crate::permissions::ApprovalBroker::new(
                crate::permissions::approval_timeout_from_env(),
            )),
            logs: crate::logs::default_store(),
            project_env,
        };
        // Backfill project attribution for legacy vulnerabilities / traffic / sitemap sites
        // (idempotent; failures never block startup).
        state.migrate_project_data();
        state
    }

    /// One-time backfill of `project_id` on legacy vulnerability / traffic / sitemap-site
    /// records (gated by a marker file in the session directory so intentionally detached
    /// `project_id: None` records are never re-attached on later startups):
    /// * records with a `session_id` inherit the session's project only when the session meta
    ///   exists and names an existing project; otherwise they stay unattributed (`None`);
    /// * records without a `session_id` are legacy data and fall back to the default project
    ///   on the initial migration run only.
    ///
    /// Safe to call more than once: after the first run the marker makes this a no-op.
    pub fn migrate_project_data(&self) {
        let session_dir = self.session_dir.clone();
        if project_data_migrated(&session_dir) {
            return;
        }
        let projects = Arc::clone(&self.projects);
        let default_id = self.projects.default_project_id();

        // Vulnerabilities: strict session attribution; legacy no-session records get the
        // default project on this one-time run.
        let vulns = self.browser_pool.vuln_store();
        let session_dir_v = session_dir.clone();
        let projects_v = Arc::clone(&projects);
        let default_v = default_id.clone();
        let v_changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vulns.migrate_projects(|record| match record.session_id.as_deref() {
                Some(sid) => session_project_strict(&projects_v, &session_dir_v, sid),
                None => default_v.clone(),
            })
        }))
        .unwrap_or_else(|_| {
            tracing::warn!("vulnerability project migration failed; continuing");
            0
        });

        // Traffic: same rules (session → project strictly; no-session legacy → default once).
        let session_dir_t = session_dir.clone();
        let projects_t = Arc::clone(&projects);
        let default_t = default_id.clone();
        let t_changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.traffic.migrate_projects(|session_id| match session_id {
                Some(sid) => session_project_strict(&projects_t, &session_dir_t, sid),
                None => default_t.clone(),
            })
        }))
        .unwrap_or_else(|_| {
            tracing::warn!("traffic project migration failed; continuing");
            0
        });

        // Sitemap sites: same rules.
        let session_dir_s = session_dir.clone();
        let projects_s = Arc::clone(&projects);
        let default_s = default_id.clone();
        let s_changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.browser_pool.sitemap_store().migrate_projects(|session_id| match session_id {
                Some(sid) => session_project_strict(&projects_s, &session_dir_s, sid),
                None => default_s.clone(),
            })
        }))
        .unwrap_or_else(|_| {
            tracing::warn!("sitemap project migration failed; continuing");
            0
        });

        mark_project_data_migrated(&session_dir);
        if v_changed > 0 || t_changed > 0 || s_changed > 0 {
            tracing::info!(
                vulns = v_changed,
                traffic = t_changed,
                sites = s_changed,
                "legacy project data migration finished"
            );
        }
    }

    /// Replace the fetched model catalog (tests / custom deployments).
    pub fn with_models(mut self, models: Vec<ModelCatalogEntry>) -> Self {
        self.models = models;
        self
    }

    /// Replace the project container environment manager (tests / custom deployments).
    pub fn with_project_env_manager(
        mut self,
        manager: Arc<crate::project_env::ProjectEnvManager>,
    ) -> Self {
        self.project_env = manager;
        self
    }

    /// Override the provider factory used when a session switches models (tests).
    pub fn with_llm_factory(mut self, factory: LlmFactory) -> Self {
        self.llm_factory = Some(factory);
        self
    }

    /// Override the directory read by `GET /api/agents/{agent_id}/transcript` (tests /
    /// custom deployments).
    pub fn with_transcript_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.transcript_dir = Some(dir.into());
        self
    }

    /// Replace the browser pool (tests inject a pool with fake sidecar config); `traffic` and
    /// `browser_files_dir` follow the pool so sidecar notifications and screenshots stay
    /// consistent with the served endpoints.
    pub fn with_browser_pool(mut self, pool: Arc<BrowserPool>) -> Self {
        self.browser_files_dir = pool.screenshots_root().to_path_buf();
        self.traffic = pool.traffic_store();
        self.browser_pool = pool;
        crate::browser::bind_pool_to_tools(&self.tools, &self.browser_pool);
        self
    }

    /// Override the directory served by `GET /api/tool-files/browser/{filename}` (tests).
    pub fn with_browser_files_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.browser_files_dir = dir.into();
        self
    }

    /// Override the interactive permission approval timeout (tests / custom deployments).
    pub fn with_approval_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.approvals = Arc::new(crate::permissions::ApprovalBroker::new(timeout));
        self
    }

    /// Replace the log center store (tests inject a temp-dir store).
    pub fn with_logs(mut self, logs: Arc<crate::logs::LogStore>) -> Self {
        self.logs = logs;
        self
    }

    /// Effective directory served by the subagent transcript endpoint.
    pub fn transcript_dir(&self) -> PathBuf {
        self.transcript_dir
            .clone()
            .unwrap_or_else(default_transcript_dir)
    }

    /// Copy of the current effective runtime configuration.
    pub fn config_snapshot(&self) -> Config {
        self.config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Shared handle to the live runtime configuration (providers re-read it before every
    /// model request so hot-reloaded settings apply to the next request).
    pub(crate) fn config_handle(&self) -> Arc<RwLock<Config>> {
        Arc::clone(&self.config)
    }

    /// Replace the effective runtime configuration (used by `PUT /api/config`).
    pub fn set_config(&self, config: Config) {
        self.project_env.update_runtime_config(
            config.project_env_enabled,
            config.project_env_image.clone(),
            config.project_env_idle_minutes,
        );
        // Browser pool settings that apply without a restart: policy (block_private, domains),
        // headless mode for newly started instances, and the idle sweeper timeout.
        self.browser_pool
            .set_policy_config(crate::browser::policy::BrowserPolicyConfig::from(&config));
        self.browser_pool.set_headless(config.browser_headless);
        self.browser_pool.set_idle_timeout_ms(config.browser_idle_timeout_ms);
        *self
            .config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = config;
    }

    /// Catalog exposed by `GET /api/meta`: the fetched entries plus the configured model when
    /// the gateway catalog does not list it, with settings `model_limits` overrides applied so
    /// the response carries the effective metadata (settings > gateway > ZCode table).
    pub fn model_catalog(&self) -> Vec<ModelCatalogEntry> {
        let mut entries = self.models.clone();
        let cfg = self.config_snapshot();
        ensure_configured_model(&mut entries, &cfg.model);
        for entry in &mut entries {
            if let Some(limits) = cfg.model_limits.get(entry.id.trim()) {
                entry.context_window = Some(limits.context_window);
                entry.max_output_tokens = limits.max_output_tokens;
            }
        }
        entries
    }

    /// Effective per-model limits used for runtime compaction decisions: the startup catalog
    /// metadata (gateway + ZCode table), synthesized entries for the configured model, the
    /// retry chain and every model explicitly configured by an agent definition, overlaid
    /// with `cfg.model_limits` settings overrides. `Config::model_limits` itself stays
    /// override-only (never polluted with catalog metadata).
    pub fn effective_model_limits_for(
        &self,
        cfg: &crate::config::Config,
    ) -> std::collections::HashMap<String, crate::config::ModelLimits> {
        let mut limits = std::collections::HashMap::new();
        let mut entries = self.models.clone();
        ensure_configured_model(&mut entries, &cfg.model);
        for id in &cfg.llm_fallback_models {
            let entry = crate::providers::synthesize_model_entry(id);
            if !entries.iter().any(|existing| existing.id == entry.id) {
                entries.push(entry);
            }
        }
        for entry in &entries {
            if let Some(context_window) = entry.context_window.filter(|window| *window > 0) {
                limits.insert(
                    entry.id.trim().to_string(),
                    crate::config::ModelLimits {
                        context_window,
                        max_output_tokens: entry.max_output_tokens,
                    },
                );
            }
        }
        // Subagent definitions may override the model; synthesize their ZCode catalog windows
        // too so a child override resolves a model-relative autocompact threshold (BUG-49).
        let agents = crate::agents::AgentRegistry::new(&cfg.cwd);
        crate::agents::registry::merge_agent_model_limits(&mut limits, &agents);
        for (id, override_limits) in &cfg.model_limits {
            limits.insert(id.trim().to_string(), override_limits.clone());
        }
        limits
    }

    /// Effective project id for a session's metadata: the meta's `project_id` when it points
    /// at an existing project. A dangling explicit project id yields `None` (unattributed);
    /// legacy / pre-project sessions without a project id fall back to the default project.
    pub(crate) fn session_project_id(
        &self,
        meta: Option<&crate::session_meta::SessionMeta>,
    ) -> Option<String> {
        match meta.and_then(|meta| meta.project_id.as_deref()) {
            Some(project_id) if self.projects.get(project_id).is_some() => {
                Some(project_id.to_string())
            }
            Some(_) => None,
            None => self.projects.default_project_id(),
        }
    }

    /// Display name of a project id (`None` when the project no longer exists).
    pub(crate) fn project_name(&self, project_id: Option<&str>) -> Option<String> {
        project_id.and_then(|id| self.projects.get(id)).map(|project| project.name)
    }

    /// Effective working directory for a session: `meta.cwd`, then the owning project's cwd,
    /// then the global configured cwd.
    pub(crate) fn effective_session_cwd(
        &self,
        meta: Option<&crate::session_meta::SessionMeta>,
    ) -> PathBuf {
        if let Some(cwd) = meta.map(|meta| meta.cwd.trim()).filter(|cwd| !cwd.is_empty()) {
            return PathBuf::from(cwd);
        }
        let project_id = self.session_project_id(meta);
        if let Some(cwd) = project_id
            .as_deref()
            .and_then(|id| self.projects.get(id))
            .map(|project| project.cwd)
            .filter(|cwd| !cwd.trim().is_empty())
        {
            return PathBuf::from(cwd);
        }
        self.cwd.clone()
    }

    /// Get or create the runtime slot for `session_id` and make sure its task watcher runs.
    pub fn slot(self: &Arc<Self>, session_id: &str) -> Arc<SessionSlot> {
        let slot = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(
                sessions
                    .entry(session_id.to_string())
                    .or_insert_with(|| Arc::new(SessionSlot::new())),
            )
        };
        slot.attach_state(self, session_id);
        slot.ensure_watcher();
        slot
    }
}

/// A pending `mode: "interrupt"` user message. The first item in FIFO order starts the next
/// run with `trigger: "interrupt"`; its own model/effort overrides apply to that run.
#[derive(Debug, Clone)]
pub(crate) struct InterruptMessage {
    pub content: String,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub client_id: Option<String>,
}

/// Correlation metadata for one message queued into the main agent inbox (content as
/// delivered, plus the optional client id echoed in the `user_message` event).
#[derive(Debug, Clone)]
pub(crate) struct QueuedMeta {
    pub content: String,
    pub client_id: Option<String>,
}

/// Coordination state shared between HTTP submissions, the task watcher and the per-slot
/// supervisor. All run-start/idle transitions happen under this lock together with
/// [`SessionSlot::active`].
#[derive(Default)]
pub(crate) struct Coord {
    /// Pending interrupt messages, FIFO.
    pub interrupts: VecDeque<InterruptMessage>,
    /// Model override to apply at the next run start (set by queued messages).
    pub pending_model: Option<String>,
    /// Reasoning-effort override to apply at the next run start (set by queued messages).
    pub pending_effort: Option<String>,
    /// Consecutive background-notification auto-continue runs since the last user action.
    pub auto_continue_count: u32,
    /// Set when `auto_continue_count` hit the cap; blocks further automatic wakes until a
    /// real user action (message / interrupt / inbox item) resets it (BUG-04).
    pub auto_continue_suppressed: bool,
}

/// Per-session runtime state kept between agent turns.
#[derive(Debug, Clone)]
pub(crate) enum PendingOutputFormat {
    Set(serde_json::Value),
    Clear,
}

pub struct SessionSlot {
    /// Whether an agent loop is currently executing for this session.
    pub running: AtomicBool,
    /// Cooperative cancel flag handed to the context (`cancel_flag`).
    pub cancel: Arc<AtomicBool>,
    /// The agent context of the previous turn (taken while a run or the supervisor owns it).
    pub ctx: AsyncMutex<Option<AgentContext>>,
    pub(crate) pending_output_format: std::sync::Mutex<Option<PendingOutputFormat>>,
    /// Persistent background-task registry owned by the slot (shared with every context the
    /// slot builds or reuses, so tasks stay queryable over HTTP during a run and across turns).
    pub tasks: Arc<TaskRegistry>,
    /// Main-agent inbox: queued user messages are drained by the loop at round start.
    pub inbox: Arc<AsyncMutex<Vec<String>>>,
    /// Session-level append-only event stream (ring buffer + live broadcast).
    pub events: Arc<SessionEvents>,
    /// Whether the per-slot supervisor currently owns the session (a run is active or the
    /// supervisor is transitioning between runs). Read/written together with [`Coord`].
    pub(crate) active: AtomicBool,
    /// Coordination state guarded by an async mutex.
    pub(crate) coord: AsyncMutex<Coord>,
    /// Metadata for queued inbox messages, in push order (client-id correlation).
    pub(crate) queued_meta: Mutex<VecDeque<QueuedMeta>>,
    /// Monotonic run counter for `run_id` strings (`r-1`, `r-2`, ...).
    pub(crate) run_counter: AtomicU64,
    /// Spawn the task watcher at most once.
    watcher_started: AtomicBool,
    /// Back-reference to the owning [`WebState`] (weak, avoids a reference cycle) used to
    /// rebuild a context when a background task completes while the session is idle.
    state: OnceLock<Weak<WebState>>,
    /// Session id of this slot (set alongside `state`).
    session_id: OnceLock<String>,
    /// Set when the session is being deleted: background watchers/supervisors/late event
    /// forwarders must stop publishing or auto-continuing an orphan session.
    pub(crate) deleted: AtomicBool,
    /// Last runtime configuration applied to this slot's [`AgentContext`] (used to apply
    /// hot config changes from `PUT /api/config` to reused contexts).
    pub(crate) config_seen: Mutex<Option<Config>>,
}

/// Serializes web-side read-modify-write updates of session metadata files (manual rename,
/// initial meta creation and background auto-title persistence) so an auto-title write can
/// never clobber a manual rename and vice versa.
pub(crate) fn lock_meta_io() -> std::sync::MutexGuard<'static, ()> {
    static META_IO_LOCK: Mutex<()> = Mutex::new(());
    META_IO_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Default for SessionSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionSlot {
    /// Create an idle slot with no context yet (the context is rebuilt from disk on demand).
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            ctx: AsyncMutex::new(None),
            pending_output_format: std::sync::Mutex::new(None),
            tasks: Arc::new(TaskRegistry::new()),
            inbox: Arc::new(AsyncMutex::new(Vec::new())),
            events: Arc::new(SessionEvents::default()),
            active: AtomicBool::new(false),
            coord: AsyncMutex::new(Coord::default()),
            queued_meta: Mutex::new(VecDeque::new()),
            run_counter: AtomicU64::new(0),
            watcher_started: AtomicBool::new(false),
            state: OnceLock::new(),
            session_id: OnceLock::new(),
            deleted: AtomicBool::new(false),
            config_seen: Mutex::new(None),
        }
    }

    /// Remember the owning state and session id (called by [`WebState::slot`]).
    pub(crate) fn attach_state(&self, state: &Arc<WebState>, session_id: &str) {
        let _ = self.state.set(Arc::downgrade(state));
        let _ = self.session_id.set(session_id.to_string());
    }

    /// Whether a run or the supervisor currently owns this slot.
    pub fn is_busy(&self) -> bool {
        self.running.load(Ordering::SeqCst) || self.active.load(Ordering::SeqCst)
    }

    /// Whether this slot has been removed by session deletion.
    pub(crate) fn is_deleted(&self) -> bool {
        self.deleted.load(Ordering::SeqCst)
    }

    /// Record that the slot's context was built from (or synchronized with) `config`.
    pub(crate) fn record_config_seen(&self, config: Config) {
        *self
            .config_seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(config);
    }

    /// Next unique run id for this session (`r-1`, `r-2`, ...).
    pub(crate) fn next_run_id(&self) -> String {
        let n = self.run_counter.fetch_add(1, Ordering::SeqCst) + 1;
        format!("r-{n}")
    }

    /// Pop the client id of the oldest queued message whose content matches `content`.
    /// Queued messages are drained in FIFO order so the front item is the expected match.
    pub(crate) fn take_queued_client_id(&self, content: &str) -> Option<String> {
        let mut meta = self
            .queued_meta
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if meta.front().is_some_and(|item| item.content == content) {
            meta.pop_front().and_then(|item| item.client_id)
        } else {
            None
        }
    }

    /// Spawn the background-task watcher once: publishes a `tasks` snapshot at start and on
    /// every registry version bump, and wakes the supervisor when a task notification arrives
    /// while the slot is idle.
    pub(crate) fn ensure_watcher(self: &Arc<Self>) {
        if self.watcher_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.watcher_started.store(false, Ordering::SeqCst);
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let Some(slot) = weak.upgrade() else { return };
            if slot.is_deleted() {
                return;
            }
            let mut version_rx = slot.tasks.subscribe();
            runner::publish_tasks_snapshot(&slot);
            let session_id = slot.session_id.get().cloned().unwrap_or_default();
            drop(slot);
            loop {
                match version_rx.changed().await {
                    Ok(()) => {
                        let Some(slot) = weak.upgrade() else { break };
                        if slot.is_deleted() {
                            break;
                        }
                        runner::publish_tasks_snapshot(&slot);
                        if slot.tasks.has_pending_model_messages() {
                            runner::wake_if_idle(&slot, &session_id);
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Cross-origin protection (replaces permissive CORS)
// ---------------------------------------------------------------------------

/// Parsed `scheme://host:port` origin (default port normalized).
#[derive(Debug, Clone, PartialEq, Eq)]
struct OriginParts {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_origin(raw: &str) -> Option<OriginParts> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let url = url::Url::parse(trimmed).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    if url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    if url.path() != "/" && !url.path().is_empty() {
        return None;
    }
    let host = url.host_str()?.trim_matches(['[', ']']).to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default()?;
    Some(OriginParts { scheme, host, port })
}

/// Parse a `Host` header (`host`, `host:port`, `[::1]:port`).
fn parse_host_header(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_ascii_lowercase();
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        return Some((host, port));
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            if host.is_empty() {
                return None;
            }
            Some((host.to_ascii_lowercase(), Some(port.parse::<u16>().ok()?)))
        }
        _ => Some((trimmed.to_ascii_lowercase(), None)),
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Whether the configured bind host is a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
fn is_loopback_bind_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    is_loopback_host(&h) || h.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// Whether the request `Host` header names the same authority as `origin`
/// (treating `localhost`, `127.0.0.1` and `::1` as equivalent on the same port).
fn origin_matches_host(origin: &OriginParts, host_header: Option<&str>) -> bool {
    let Some(raw_host) = host_header else {
        return false;
    };
    let Some((host, port)) = parse_host_header(raw_host) else {
        return false;
    };
    let host_matches =
        origin.host == host || (is_loopback_host(&origin.host) && is_loopback_host(&host));
    if !host_matches {
        return false;
    }
    match port {
        Some(port) => port == origin.port,
        None => {
            let default_port = if origin.scheme == "https" { 443 } else { 80 };
            origin.port == default_port
        }
    }
}

fn parse_allowed_origins(entries: &[String]) -> Vec<OriginParts> {
    let mut allowed = Vec::new();
    for raw in entries {
        match parse_origin(raw) {
            Some(parts) => {
                if !allowed.contains(&parts) {
                    allowed.push(parts);
                }
            }
            None => tracing::warn!(origin = %raw, "ignoring invalid OXSY_CORS_ORIGINS entry"),
        }
    }
    allowed
}

fn cors_origins_from_env() -> Vec<String> {
    std::env::var(CORS_ORIGINS_ENV)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Resolve the optional web access token: `OXSY_WEB_TOKEN` wins, then `<OXSY_HOME>/web-token`.
fn web_token_from_env_or_file() -> Option<String> {
    let env_value = std::env::var(WEB_TOKEN_ENV).ok();
    let file_path = crate::config::oxsy_home_dir().map(|home| home.join(WEB_TOKEN_FILE_NAME));
    load_web_token(env_value.as_deref(), file_path.as_deref())
}

/// Pure token loader behind [`web_token_from_env_or_file`] (trimmed; blank means unset).
fn load_web_token(env_value: Option<&str>, file_path: Option<&Path>) -> Option<String> {
    if let Some(token) = env_value.map(str::trim).filter(|token| !token.is_empty()) {
        return Some(token.to_string());
    }
    let path = file_path?;
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let token = text.trim();
            if token.is_empty() {
                None
            } else {
                Some(token.to_string())
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            tracing::warn!(path = %path.display(), %err, "cannot read web access token file");
            None
        }
    }
}

fn parse_env_flag(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|value| value.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn web_require_token_from_env() -> bool {
    parse_env_flag(std::env::var(WEB_REQUIRE_TOKEN_ENV).ok().as_deref())
}

/// Resolution result of the web access token, including whether it was auto-generated.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedWebToken {
    token: String,
    generated: bool,
    persisted_path: Option<PathBuf>,
}

/// Generate a high-entropy (256-bit) hex access token from two v4 UUIDs (OS CSPRNG).
fn generate_web_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Persist an auto-generated token to `path`, owner-only (0600 on Unix).
fn write_web_token_file(path: &Path, token: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            format!("cannot create token directory {}: {err}", parent.display())
        })?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| format!("cannot write web token file {}: {err}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("cannot set permissions on web token file {}: {err}", path.display()))?;
        writeln!(file, "{token}")
            .map_err(|err| format!("cannot write web token file {}: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("cannot sync web token file {}: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, format!("{token}\n"))
            .map_err(|err| format!("cannot write web token file {}: {err}", path.display()))?;
    }
    Ok(())
}

/// Resolve the effective web access token.
///
/// * An already configured token (`OXSY_WEB_TOKEN` or the token file) always wins.
/// * Without a configured token, `require = false` keeps authentication disabled (backward
///   compatible), while `require = true` generates a fresh token and persists it to
///   `file_path` (mode 0600) so subsequent startups reuse it.
fn resolve_web_access_token(
    require: bool,
    env_value: Option<&str>,
    file_path: Option<&Path>,
) -> Result<Option<ResolvedWebToken>, String> {
    if let Some(token) = load_web_token(env_value, file_path) {
        return Ok(Some(ResolvedWebToken {
            token,
            generated: false,
            persisted_path: None,
        }));
    }
    if !require {
        return Ok(None);
    }
    let token = generate_web_token();
    let persisted_path = match file_path {
        Some(path) => {
            write_web_token_file(path, &token)?;
            Some(path.to_path_buf())
        }
        None => None,
    };
    Ok(Some(ResolvedWebToken { token, generated: true, persisted_path }))
}

/// Host-header allow check applied to every request (independent of the bind address):
/// loopback names, any IPv4/IPv6 literal (LAN IP access), the configured bind host and the
/// host of any explicitly whitelisted CORS origin are accepted; forged domain Hosts
/// (e.g. `evil.example.com` during DNS rebinding) are rejected.
///
/// A missing `Host` header is rejected once a bind host is configured; embedded/test routers
/// built without `bind_host` keep accepting relative-URI requests without `Host`.
fn host_header_allowed(
    host_header: Option<&str>,
    bind_host: Option<&str>,
    allowed_origins: &[OriginParts],
) -> bool {
    let Some(raw) = host_header else {
        return bind_host.is_none();
    };
    let Some((host, _port)) = parse_host_header(raw) else {
        return false;
    };
    if is_loopback_host(&host) || host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some(bind) = bind_host {
        let bind = bind.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if !bind.is_empty() && host == bind {
            return true;
        }
    }
    allowed_origins.iter().any(|origin| origin.host == host)
}

/// Non-GET requests without an `Origin` header that use a CORS-safelisted simple content type
/// (`text/plain`, `application/x-www-form-urlencoded`) are the classic cross-site form/fetch
/// shape (e.g. `fetch(..., {mode:"no-cors", body:"..."})`); reject them. Multipart uploads
/// (file attachments) and JSON requests are unaffected.
fn is_obviously_cross_site_write(method: &Method, headers: &HeaderMap) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    let Some(content_type) = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(media_type.as_str(), "text/plain" | "application/x-www-form-urlencoded")
}

/// Whether `path` is an `/api/*` endpoint protected by the optional web access token.
/// MCP management mutations (add / edit / delete / reconnect / enable / disable) require an
/// access token even when the optional global token is not configured: otherwise anyone who
/// can reach the Web API could persist an arbitrary `command` and have the platform start it.
fn is_mcp_admin_mutation(method: &Method, path: &str) -> bool {
    let path = path.trim_end_matches('/');
    if path == "/api/mcp/servers" {
        return *method == Method::POST;
    }
    let Some(rest) = path.strip_prefix("/api/mcp/servers/") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    match *method {
        Method::PATCH | Method::PUT | Method::DELETE => true,
        Method::POST => rest.ends_with("/reconnect") || rest.ends_with("/toggle"),
        _ => false,
    }
}

/// Rejection when an MCP admin mutation arrives and no web access token is configured.
fn mcp_admin_token_not_configured_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "MCP 管理接口需要访问令牌，但平台尚未配置访问令牌；请先配置访问令牌（OXSY_WEB_TOKEN 或 <OXSY_HOME>/web-token）后再调用"
        })),
    )
        .into_response()
}

/// Health-check probes (`/api/health*`) and non-API/static paths are exempt.
fn path_requires_web_token(path: &str) -> bool {
    if !(path == "/api" || path.starts_with("/api/")) {
        return false;
    }
    !path.starts_with("/api/health")
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn token_matches(expected: &str, candidate: &str) -> bool {
    constant_time_eq(expected.as_bytes(), candidate.trim().as_bytes())
}

fn request_has_valid_token(req: &Request, expected: &str) -> bool {
    if let Some(value) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        let value = value.trim();
        if value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
            && token_matches(expected, &value[7..])
        {
            return true;
        }
    }
    if let Some(value) = req
        .headers()
        .get("x-oxsy-token")
        .and_then(|value| value.to_str().ok())
    {
        if token_matches(expected, value) {
            return true;
        }
    }
    if let Some(query) = req.uri().query() {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if matches!(key.as_ref(), "token" | "access_token") && token_matches(expected, &value) {
                return true;
            }
        }
    }
    if request_cookie_matches(req, WEB_TOKEN_COOKIE_NAME, expected) {
        return true;
    }
    false
}

/// Whether any `Cookie` header carries `name=<value>` matching `expected` (constant time).
fn request_cookie_matches(req: &Request, name: &str, expected: &str) -> bool {
    for header in req.headers().get_all(header::COOKIE) {
        let Ok(raw) = header.to_str() else { continue };
        for pair in raw.split(';') {
            let Some((key, value)) = pair.trim().split_once('=') else { continue };
            if key.trim() == name && token_matches(expected, value.trim()) {
                return true;
            }
        }
    }
    false
}

/// The raw `token` / `access_token` query parameter, if present.
fn query_token_candidate(req: &Request) -> Option<String> {
    let query = req.uri().query()?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| matches!(key.as_ref(), "token" | "access_token"))
        .map(|(_, value)| value.into_owned())
}

/// Attach the auth cookie to a successful response when the request authenticated via a
/// valid `?token=` query parameter (browser first login). The token stays out of the URL for
/// subsequent same-origin fetches, which send the cookie automatically.
fn attach_token_cookie(response: &mut Response, expected: Option<&str>, query_token_valid: bool) {
    if !query_token_valid {
        return;
    }
    let Some(token) = expected else { return };
    if response.headers().contains_key(header::SET_COOKIE) {
        return;
    }
    let cookie = format!(
        "{WEB_TOKEN_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/"
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
}

fn unauthorized_response() -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "web access token required" })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn cross_origin_rejected() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": "cross-origin request rejected" })),
    )
        .into_response()
}

fn append_vary(response: &mut Response, value: &str) {
    let existing = response
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if existing
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(value))
    {
        return;
    }
    let next = if existing.trim().is_empty() {
        value.to_string()
    } else {
        format!("{existing}, {value}")
    };
    if let Ok(header_value) = HeaderValue::from_str(&next) {
        response.headers_mut().insert(header::VARY, header_value);
    }
}

fn cors_preflight_response(origin: &str, requested_headers: Option<&str>) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    let allow_headers = requested_headers
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 512
                && value
                    .bytes()
                    .all(|b| b.is_ascii_graphic() || b == b' ' || b == b',')
        })
        .unwrap_or("content-type, authorization");
    if let Ok(value) = HeaderValue::from_str(allow_headers) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, value);
    }
    headers.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    headers.insert(
        header::VARY,
        HeaderValue::from_static(
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
        ),
    );
    (StatusCode::NO_CONTENT, headers).into_response()
}

/// Cross-site write/read guard + Host validation + optional web token enforcement. Allows:
/// * requests whose `Host` header passes [`host_header_allowed`] (always validated whenever a
///   `Host` header is present, regardless of whether the server binds loopback or `0.0.0.0`);
/// * requests without an `Origin` header (curl, tests, same-origin navigation), unless
///   `Sec-Fetch-Site: cross-site` or a non-GET request uses a simple cross-site content type;
/// * whitelisted origins (`OXSY_CORS_ORIGINS`), which also receive CORS headers (including
///   OPTIONS preflight);
/// * same-origin requests whose `Origin` authority matches the request `Host`
///   (localhost / 127.0.0.1 / ::1 treated as equivalent on the same port).
///
/// When a web access token is configured (`OXSY_WEB_TOKEN` or `<OXSY_HOME>/web-token`), every
/// `/api/*` request (except health checks and CORS preflight) must present it.
///
/// Every other cross-origin request is rejected with 403 JSON and never receives CORS headers.
async fn cors_guard(
    allowed: Arc<Vec<OriginParts>>,
    bind_host: Option<String>,
    token: Option<String>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let origin_header = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let sec_fetch_site = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_ascii_lowercase());
    let is_cross_site = sec_fetch_site.as_deref() == Some("cross-site");
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|authority| authority.as_str().to_string()));
    let is_preflight = method == Method::OPTIONS
        && req.headers().contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let requested_headers = req
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    // Always validate Host (DNS rebinding guard) — not only for loopback binds.
    if !host_header_allowed(host_header.as_deref(), bind_host.as_deref(), &allowed) {
        return cross_origin_rejected();
    }

    let auth_required = token.as_deref().filter(|expected| !expected.is_empty());
    // MCP admin mutations must always be token-authenticated; when the platform has no token
    // configured, fail closed with an explicit "configure a token first" message.
    if auth_required.is_none() && is_mcp_admin_mutation(&method, req.uri().path()) {
        return mcp_admin_token_not_configured_response();
    }
    let query_token = query_token_candidate(&req);
    let query_token_valid = auth_required.is_some_and(|expected| {
        query_token
            .as_deref()
            .is_some_and(|candidate| token_matches(expected, candidate))
    });
    let token_ok = |req: &Request| -> bool {
        let Some(expected) = auth_required else {
            return true;
        };
        // CORS preflight (OPTIONS) is exempt so browsers can negotiate headers.
        if method == Method::OPTIONS {
            return true;
        }
        if !path_requires_web_token(req.uri().path()) {
            return true;
        }
        request_has_valid_token(req, expected)
    };

    let Some(raw_origin) = origin_header else {
        if is_cross_site || is_obviously_cross_site_write(&method, req.headers()) {
            return cross_origin_rejected();
        }
        if !token_ok(&req) {
            return unauthorized_response();
        }
        let mut response = next.run(req).await;
        attach_token_cookie(&mut response, auth_required, query_token_valid);
        return response;
    };

    let parsed = parse_origin(&raw_origin);
    let whitelisted = parsed.as_ref().is_some_and(|origin| allowed.contains(origin));
    if whitelisted {
        if is_preflight {
            return cors_preflight_response(&raw_origin, requested_headers.as_deref());
        }
        if !token_ok(&req) {
            return unauthorized_response();
        }
        let mut response = next.run(req).await;
        if let Ok(value) = HeaderValue::from_str(&raw_origin) {
            response
                .headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        }
        append_vary(&mut response, "Origin");
        attach_token_cookie(&mut response, auth_required, query_token_valid);
        return response;
    }

    let same_origin = parsed
        .as_ref()
        .is_some_and(|origin| origin_matches_host(origin, host_header.as_deref()));
    if same_origin {
        if !token_ok(&req) {
            return unauthorized_response();
        }
        let mut response = next.run(req).await;
        attach_token_cookie(&mut response, auth_required, query_token_valid);
        return response;
    }

    // Unknown cross-origin request: reject both reads and writes; no CORS headers are emitted.
    cross_origin_rejected()
}

/// Build the axum application (API + static frontend) for `state`.
pub fn router(state: Arc<WebState>) -> Router {
    router_with_cors_origins(state, cors_origins_from_env())
}

/// Same as [`router`] with an explicit CORS origin allow-list (tests / custom deployments).
pub(crate) fn router_with_cors_origins(
    state: Arc<WebState>,
    allowed_origins: Vec<String>,
) -> Router {
    let token = web_token_from_env_or_file();
    router_with_guard(state, allowed_origins, token)
}

/// Same as [`router_with_cors_origins`] with an explicit web access token (`None` keeps the
/// token check disabled for backward compatibility; tests use this to avoid env mutation).
pub(crate) fn router_with_guard(
    state: Arc<WebState>,
    allowed_origins: Vec<String>,
    token: Option<String>,
) -> Router {
    let bind_host = state
        .bind_host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_string);
    let app = build_app_router(state);
    let allowed = Arc::new(parse_allowed_origins(&allowed_origins));
    app.layer(middleware::from_fn(move |req, next| {
        let allowed = Arc::clone(&allowed);
        let bind_host = bind_host.clone();
        let token = token.clone();
        async move { cors_guard(allowed, bind_host, token, req, next).await }
    }))
}

/// Validate the ownership query scope (`project_id` / `session_id`) on the asset list and
/// export endpoints. Those handlers live in `crate::assets::http`, so the check is applied here
/// as a narrow route middleware: unknown project or malformed session -> 400, a session that
/// does not belong to the named project -> 403.
async fn validate_asset_scope_middleware(
    axum::extract::State(state): axum::extract::State<Arc<WebState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if req.method() == Method::GET && (path == "/api/assets" || path == "/api/assets/export") {
        let query = req.uri().query().unwrap_or("");
        let pairs: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let project_id = pairs
            .get("project_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let session_id = pairs
            .get("session_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(pid) = project_id.as_deref()
            && state.projects.get(pid).is_none()
        {
            return api::json_error(
                StatusCode::BAD_REQUEST,
                format!("unknown project_id `{pid}`"),
            );
        }
        if let Some(sid) = session_id.as_deref()
            && crate::session::validate_session_id(sid).is_err()
        {
            return api::json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid `session_id` `{sid}`"),
            );
        }
        // Only reject a conflicting pair when the session records an explicit owner project
        // (legacy sessions without metadata are filtered by raw session_id by the asset
        // handlers and must stay readable).
        if let (Some(pid), Some(sid)) = (project_id.as_deref(), session_id.as_deref()) {
            let owner = crate::session_meta::load(&state.session_dir, sid)
                .and_then(|meta| meta.project_id)
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty());
            if let Some(owner) = owner
                && owner != pid
            {
                return api::json_error(
                    StatusCode::FORBIDDEN,
                    format!("session_id `{sid}` belongs to project `{owner}`, not `{pid}`"),
                );
            }
        }
    }
    next.run(req).await
}

fn build_app_router(state: Arc<WebState>) -> Router {
    let static_dir = state
        .static_dir
        .as_deref()
        .filter(|dir| dir.is_dir())
        .map(Path::to_path_buf);
    let api = Router::new()
        // Documented in `docs/参考/API参考.md` §系统. `/api/health*` is exempt from the web
        // access token (see `path_requires_web_token`); `/ping` lives at the root so probes can
        // hit it without the `/api` prefix.
        .route("/api/health", axum::routing::get(|| async { "healthy" }))
        .route("/api/health/live", axum::routing::get(|| async { "live" }))
        .merge(session_api::router())
        .merge(project_api::router())
        .merge(files_api::router())
        .merge(attachment_api::router())
        .merge(config_api::router())
        .merge(tasks_api::router())
        .merge(blackboard_api::router())
        .merge(usage_api::router())
        .merge(crate::sitemap::http::router())
        .merge(crate::assets::http::router())
        .merge(logs_api::router())
        .merge(intercepts_api::router())
        .merge(mcp_api::router())
        .merge(api::router())
        .route("/api", axum::routing::any(api::api_not_found))
        .route("/api/", axum::routing::any(api::api_not_found));
    let api = api.layer(middleware::from_fn_with_state(
        state.clone(),
        validate_asset_scope_middleware,
    ));
    let app = Router::new()
        .route("/ping", axum::routing::get(|| async { "ok" }))
        .merge(api)
        .with_state(state);
    match static_dir {
        Some(dir) => {
            // Next.js content-hashed assets under `/_next/static/*` are immutable; everything
            // else (HTML documents, RSC payloads, non-hashed public files, SPA fallback) must be
            // revalidated on every navigation so a new deployment is picked up immediately.
            let immutable = |service| {
                SetResponseHeader::overriding(
                    service,
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                )
            };
            let no_store = |service| {
                SetResponseHeader::overriding(service, header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
            };
            let hashed = immutable(ServeDir::new(dir.join("_next").join("static")));
            let index = dir.join("index.html");
            let serve = no_store(ServeDir::new(dir).fallback(ServeFile::new(index)));
            app.nest_service("/_next/static", hashed)
                .fallback_service(serve)
        }
        None => app.fallback(missing_frontend),
    }
}

/// Resolve the static frontend directory: `--static-dir` > `OXSY_WEB_DIR` > `./web/out`.
fn resolve_static_dir(arg: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = arg {
        return dir;
    }
    if let Some(dir) = std::env::var_os(WEB_DIR_ENV) {
        let dir = PathBuf::from(dir);
        if !dir.as_os_str().is_empty() {
            return dir;
        }
    }
    PathBuf::from(DEFAULT_STATIC_DIR)
}

/// Start the web server on the requested host/port until the process exits.
pub async fn run_web(
    mut config: Config,
    args: WebArgs,
    llm: Arc<dyn LlmProvider>,
    tools: Arc<ToolRegistry>,
    mcp: Arc<McpManager>,
) -> Result<(), String> {
    // Web sessions never block `end_turn` on background tasks: the per-slot supervisor
    // auto-continues when a task finishes instead.
    config.wait_background_on_end = false;
    let host = args.host.clone();
    let port = args.port;
    let static_dir = Some(resolve_static_dir(args.static_dir));
    // Best effort: a failed catalog request only yields an empty catalog (the configured
    // model is still synthesized by `model_catalog`), never a startup failure.
    let mut models = if crate::providers::provider_kind_for_config(&config)
        == crate::providers::ProviderKind::OpenAI
    {
        Vec::new()
    } else {
        match crate::providers::fetch_model_catalog(&config).await {
            Ok(models) => models,
            Err(err) => {
                tracing::warn!(%err, "failed to fetch the gateway model catalog; continuing with an empty catalog");
                Vec::new()
            }
        }
    };
    for m in &config.llm_fallback_models {
        let entry = crate::providers::synthesize_model_entry(m);
        if !models.iter().any(|e| e.id == entry.id) {
            models.push(entry);
        }
    }
    let idle_timeout_ms = config.browser_idle_timeout_ms;
    let _ = idle_timeout_ms;
    let log_retention_days = config.log_retention_days;
    let cleanup_cwd = config.cwd.clone();
    // Startup cleanup of expired log files, then every 6 hours. Retention days are re-read
    // from the current settings on each periodic run so changes apply without a restart.
    let startup_cleanup = crate::logs::cleanup_expired_files(
        &crate::logs::default_logs_dir(),
        log_retention_days,
        crate::logs::now_unix_ms(),
    );
    if startup_cleanup > 0 {
        tracing::info!(removed = startup_cleanup, days = log_retention_days, "cleaned expired log files");
    }
    mcp.attach_tool_registry(&tools);
    crate::mcp::slash::register_active_manager(Arc::clone(&mcp));
    let mut state = WebState::new(config, llm, tools, mcp, static_dir).with_models(models);
    state.bind_host = Some(host.clone());
    let state = Arc::new(state);
    state.project_env.set_platform_ports(vec![port]);
    crate::project_env::set_global_manager(Arc::clone(&state.project_env));
    let startup_env_projects: Vec<_> = state
        .projects
        .list()
        .into_iter()
        .filter(|project| state.project_env.is_enabled(&project.id))
        .map(|project| {
            let cwd = if project.cwd.trim().is_empty() {
                state.cwd.clone()
            } else {
                PathBuf::from(project.cwd)
            };
            (project.id, cwd, project.scope)
        })
        .collect();
    state.project_env.spawn_startup_reconcile(startup_env_projects);
    state.project_env.spawn_idle_sweeper();
    state.browser_pool.spawn_idle_sweeper();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(6 * 60 * 60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let days = crate::config::Config::load(&cleanup_cwd)
                .map(|cfg| cfg.log_retention_days)
                .unwrap_or(log_retention_days);
            let removed = crate::logs::cleanup_expired_files(
                &crate::logs::default_logs_dir(),
                days,
                crate::logs::now_unix_ms(),
            );
            if removed > 0 {
                tracing::info!(removed, days, "cleaned expired log files");
            }
        }
    });
    // Access token: when configured (or required via `--require-token` /
    // `OXSY_WEB_REQUIRE_TOKEN=1`), every `/api/*` request (except `/api/health*` and OPTIONS
    // preflight) must present it. Required mode auto-generates and persists a token when none
    // exists; when absent we stay backward compatible, but loudly warn for non-loopback binds
    // because the API is then reachable by anyone on the network.
    let require_token = args.require_token || web_require_token_from_env();
    let env_token = std::env::var(WEB_TOKEN_ENV).ok();
    let token_file_path = crate::config::oxsy_home_dir().map(|home| home.join(WEB_TOKEN_FILE_NAME));
    let resolved_token = resolve_web_access_token(
        require_token,
        env_token.as_deref(),
        token_file_path.as_deref(),
    )?;
    let web_token = resolved_token.as_ref().map(|resolved| resolved.token.clone());
    if let Some(resolved) = &resolved_token {
        if resolved.generated {
            match &resolved.persisted_path {
                Some(path) => {
                    eprintln!(
                        "oxsy web: required web access token generated and saved to {} (mode 0600)",
                        path.display()
                    );
                }
                None => {
                    eprintln!(
                        "oxsy web: WARNING: required web access token generated but could not be persisted (OXSY_HOME unavailable)"
                    );
                }
            }
            eprintln!("oxsy web: access token: {}", resolved.token);
            eprintln!(
                "oxsy web: open http://{host}:{port}/?token=<token> in a browser to authenticate"
            );
        } else if require_token {
            tracing::info!(%host, "web access token authentication is required and enabled");
        }
    }
    if !is_loopback_bind_host(&host) {
        if web_token.is_some() {
            tracing::info!(%host, "web access token authentication is enabled");
        } else {
            tracing::warn!(
                %host,
                "web server is bound to a non-loopback address without OXSY_WEB_TOKEN or <OXSY_HOME>/web-token; \
                 anyone who can reach this port has full API access — set a token to require authentication"
            );
            eprintln!(
                "oxsy web: WARNING: bound to non-loopback host {host} without an access token; set OXSY_WEB_TOKEN or <OXSY_HOME>/web-token"
            );
        }
    }
    let app = router_with_guard(state, cors_origins_from_env(), web_token);
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|err| format!("cannot bind web server to {addr}: {err}"))?;
    let local = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or(addr);
    eprintln!("oxsy web: listening on http://{local}");
    crate::logs::log_system_event(
        "service_start",
        format!("服务启动：http://{local}"),
        serde_json::json!({
            "host": host,
            "port": port,
            "addr": local,
        }),
    );
    let serve_result = axum::serve(listener, app).await;
    let error = serve_result.as_ref().err().map(|err| err.to_string());
    crate::logs::log_system(
        if error.is_some() {
            crate::logs::LogLevel::Warn
        } else {
            crate::logs::LogLevel::Info
        },
        "service_stop",
        if error.is_some() {
            "服务异常停止"
        } else {
            "服务停止"
        },
        &crate::logs::LogContext::default(),
        serde_json::json!({ "host": host, "port": port, "error": error }),
    );
    crate::logs::default_store().flush();
    serve_result.map_err(|err| format!("web server error: {err}"))
}

/// Fallback when no static frontend directory exists: plain-text hint for pages, JSON 404
/// for unknown `/api/*` paths.
async fn missing_frontend(uri: Uri) -> Response {
    if uri.path().starts_with("/api/") || uri.path() == "/api" {
        return api::api_not_found().await;
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        "frontend not built; run `cd web && npm run build:static`, or use `npm run dev` on :3000\n",
    )
        .into_response()
}

#[cfg(test)]
mod loopback_host_guard_tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn guard_app(bind_host: Option<&str>, origins: &[&str]) -> Router {
        let allowed: Arc<Vec<OriginParts>> = Arc::new(parse_allowed_origins(
            &origins.iter().map(|origin| origin.to_string()).collect::<Vec<_>>(),
        ));
        let bind_host = bind_host.map(str::to_string);
        Router::new()
            .route("/ping", axum::routing::get(|| async { "ok" }))
            .route(
                "/api/meta",
                axum::routing::get(|| async { "meta" }).post(|| async { "posted" }),
            )
            .route("/api/health", axum::routing::get(|| async { "healthy" }))
            .route("/", axum::routing::get(|| async { "static" }))
            .layer(middleware::from_fn(move |req, next| {
                let allowed = Arc::clone(&allowed);
                let bind_host = bind_host.clone();
                async move { cors_guard(allowed, bind_host, None, req, next).await }
            }))
    }

    fn token_app(token: &str) -> Router {
        let allowed: Arc<Vec<OriginParts>> = Arc::new(parse_allowed_origins(&[
            "http://localhost:3000".to_string(),
        ]));
        let token = Some(token.to_string());
        Router::new()
            .route(
                "/api/meta",
                axum::routing::get(|| async { "meta" }).post(|| async { "posted" }),
            )
            .route("/api/health", axum::routing::get(|| async { "healthy" }))
            .route("/api/health/live", axum::routing::get(|| async { "live" }))
            .route("/", axum::routing::get(|| async { "static" }))
            .layer(middleware::from_fn(move |req, next| {
                let allowed = Arc::clone(&allowed);
                let token = token.clone();
                async move {
                    cors_guard(allowed, Some("127.0.0.1".to_string()), token, req, next).await
                }
            }))
    }

    #[test]
    fn host_header_helper_accepts_loopback_ip_literals_bind_host_and_whitelisted_origins() {
        let allowed = parse_allowed_origins(&["https://panel.example.com".to_string()]);
        // Loopback names and loopback IPs.
        assert!(host_header_allowed(Some("localhost:8080"), Some("127.0.0.1"), &allowed));
        assert!(host_header_allowed(Some("127.0.0.1:8080"), Some("127.0.0.1"), &allowed));
        assert!(host_header_allowed(Some("[::1]:8080"), Some("127.0.0.1"), &allowed));
        assert!(host_header_allowed(Some("127.0.0.2"), Some("127.0.0.1"), &allowed));
        // Pure IPv4/IPv6 literals are allowed for LAN access (also under 0.0.0.0 binds).
        assert!(host_header_allowed(Some("10.0.0.1:8080"), Some("0.0.0.0"), &allowed));
        assert!(host_header_allowed(Some("192.168.1.20:18080"), Some("0.0.0.0"), &allowed));
        assert!(host_header_allowed(Some("[fe80::1]:8080"), Some("0.0.0.0"), &allowed));
        // The configured bind host (including a hostname bind host) is allowed.
        assert!(host_header_allowed(Some("dev.internal:8080"), Some("dev.internal"), &allowed));
        // Explicit allow-listed origin host is allowed.
        assert!(host_header_allowed(Some("panel.example.com:443"), Some("0.0.0.0"), &allowed));
        // Forged domain Hosts are rejected regardless of the bind address.
        assert!(!host_header_allowed(Some("evil.example:8080"), Some("0.0.0.0"), &allowed));
        assert!(!host_header_allowed(Some("evil.example:8080"), Some("127.0.0.1"), &allowed));
        assert!(!host_header_allowed(Some("evil.example"), None, &allowed));
        // Missing Host: rejected once bind_host is configured, tolerated for embedded routers.
        assert!(!host_header_allowed(None, Some("0.0.0.0"), &allowed));
        assert!(!host_header_allowed(None, Some("127.0.0.1"), &allowed));
        assert!(host_header_allowed(None, None, &allowed));

        assert!(is_loopback_bind_host("127.0.0.1"));
        assert!(is_loopback_bind_host("localhost"));
        assert!(is_loopback_bind_host("::1"));
        assert!(!is_loopback_bind_host("0.0.0.0"));
        assert!(!is_loopback_bind_host("192.168.1.10"));
    }

    #[tokio::test]
    async fn loopback_bind_rejects_non_loopback_host_including_same_origin_rebinding() {
        let app = guard_app(Some("127.0.0.1"), &[]);
        for host in ["evil.example:8080", "rebind.test:18080"] {
            // No Origin (plain curl/rebind fetch): rejected.
            let req = Request::builder()
                .uri("/ping")
                .header("host", host)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host {host}");

            // Same-origin-looking Origin matching the attacker Host (DNS rebinding): rejected.
            let req = Request::builder()
                .uri("/ping")
                .header("host", host)
                .header("origin", format!("http://{host}"))
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "rebinding {host}");
        }
        for host in ["localhost:8080", "127.0.0.1:8080", "[::1]:8080"] {
            let req = Request::builder()
                .uri("/ping")
                .header("host", host)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "loopback host {host}");
        }
        // Missing Host on a loopback-bound server is rejected too.
        let req = Request::builder().uri("/ping").body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn non_loopback_bind_still_validates_host_and_keeps_lan_ip_access() {
        let app = guard_app(Some("0.0.0.0"), &["http://panel.example.com"]);
        // DNS rebinding Host is rejected even when bound to 0.0.0.0.
        for host in ["evil.example.com", "evil.example.com:18080"] {
            for origin in [None, Some(format!("http://{host}"))] {
                let mut builder = Request::builder().uri("/ping").header("host", host);
                if let Some(origin) = origin {
                    builder = builder.header("origin", origin);
                }
                let resp = app.clone().oneshot(builder.body(Body::empty()).unwrap()).await.unwrap();
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host {host}");
            }
        }
        // LAN IPv4/IPv6 literal access and loopback access still work.
        for host in [
            "192.168.1.50:18080",
            "10.0.0.7:18080",
            "[fd00::5]:18080",
            "127.0.0.1:18080",
            "localhost:18080",
        ] {
            let req = Request::builder()
                .uri("/ping")
                .header("host", host)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "LAN host {host}");
        }
        // Whitelisted origin host is accepted and receives CORS headers.
        let req = Request::builder()
            .uri("/ping")
            .header("host", "panel.example.com")
            .header("origin", "http://panel.example.com")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("http://panel.example.com")
        );
        // Missing Host is rejected on a configured bind.
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn originless_non_get_simple_content_types_are_rejected() {
        let app = guard_app(Some("0.0.0.0"), &[]);
        let post = |content_type: Option<&str>| {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/api/meta")
                .header("host", "127.0.0.1:18080");
            if let Some(content_type) = content_type {
                builder = builder.header("content-type", content_type);
            }
            builder.body(Body::from("{}")).unwrap()
        };
        for ct in [
            "text/plain",
            "text/plain; charset=utf-8",
            "application/x-www-form-urlencoded",
            "application/x-www-form-urlencoded; charset=utf-8",
        ] {
            let resp = app.clone().oneshot(post(Some(ct))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "content-type {ct}");
        }
        for ct in [Some("application/json"), Some("multipart/form-data; boundary=x"), None] {
            let resp = app.clone().oneshot(post(ct)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "content-type {ct:?}");
        }
        // GET with text/plain stays allowed (read-only).
        let req = Request::builder()
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("content-type", "text/plain")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // Sec-Fetch-Site: cross-site without Origin is rejected for writes too.
        let req = Request::builder()
            .method("POST")
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("content-type", "application/json")
            .header("sec-fetch-site", "cross-site")
            .body(Body::from("{}"))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn optional_web_token_checks_headers_query_and_exemptions() {
        let app = token_app("s3cret-token");
        let base = || {
            Request::builder()
                .uri("/api/meta")
                .header("host", "127.0.0.1:18080")
        };
        // Missing token → 401 JSON + WWW-Authenticate.
        let resp = app.clone().oneshot(base().body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer")
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"],
            "web access token required"
        );

        // Authorization: Bearer (scheme case-insensitive).
        for value in ["Bearer s3cret-token", "bearer s3cret-token"] {
            let req = base()
                .header("authorization", value)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "auth {value}");
        }
        // X-OXSY-Token.
        let req = base()
            .header("x-oxsy-token", "s3cret-token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        // Query token / access_token.
        for uri in [
            "/api/meta?token=s3cret-token",
            "/api/meta?x=1&access_token=s3cret-token",
        ] {
            let req = Request::builder()
                .uri(uri)
                .header("host", "127.0.0.1:18080")
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK, "{uri}");
        }
        // Wrong / missing tokens fail.
        for req in [
            base().header("authorization", "Bearer wrong").body(Body::empty()).unwrap(),
            base().header("x-oxsy-token", "wrong").body(Body::empty()).unwrap(),
            Request::builder()
                .uri("/api/meta?token=wrong")
                .header("host", "127.0.0.1:18080")
                .body(Body::empty())
                .unwrap(),
            Request::builder()
                .method("POST")
                .uri("/api/meta")
                .header("host", "127.0.0.1:18080")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        ] {
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        // POST with a valid token succeeds.
        let req = Request::builder()
            .method("POST")
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("content-type", "application/json")
            .header("authorization", "Bearer s3cret-token")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        // Same-origin request still requires the token.
        let req = Request::builder()
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("origin", "http://127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        // Health check, static files and whitelisted preflight are exempt.
        let health = Request::builder()
            .uri("/api/health")
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(health).await.unwrap().status(), StatusCode::OK);
        let root = Request::builder()
            .uri("/")
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(root).await.unwrap().status(), StatusCode::OK);
        let preflight = Request::builder()
            .method("OPTIONS")
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("origin", "http://localhost:3000")
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type, x-oxsy-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(preflight).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:3000")
        );

        // No token configured (None) keeps the API open for backward compatibility.
        let open = guard_app(Some("127.0.0.1"), &[]);
        let req = Request::builder()
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        assert_eq!(open.oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    #[test]
    fn web_token_loader_prefers_env_then_file_and_ignores_blanks() {
        let dir = crate::agents::testing::TempDir::new("web-token");
        let file = dir.path().join("web-token");
        std::fs::write(&file, "  file-token \n").unwrap();
        assert_eq!(
            load_web_token(Some("  env-token  "), Some(file.as_path())).as_deref(),
            Some("env-token")
        );
        assert_eq!(
            load_web_token(Some("   "), Some(file.as_path())).as_deref(),
            Some("file-token")
        );
        assert_eq!(
            load_web_token(None, Some(file.as_path())).as_deref(),
            Some("file-token")
        );
        let missing = dir.path().join("missing-token");
        assert_eq!(load_web_token(None, Some(missing.as_path())), None);
        assert_eq!(load_web_token(Some(""), None), None);
        std::fs::write(&file, "  \n").unwrap();
        assert_eq!(load_web_token(None, Some(file.as_path())), None);
    }

    #[test]
    fn require_token_env_flag_parses_truthy_values() {
        for raw in [Some("1"), Some("true"), Some("TRUE"), Some(" yes "), Some("On")] {
            assert!(parse_env_flag(raw), "{raw:?}");
        }
        for raw in [None, Some(""), Some("0"), Some("false"), Some("no"), Some("off"), Some("2")] {
            assert!(!parse_env_flag(raw), "{raw:?}");
        }
    }

    #[test]
    fn generated_web_tokens_are_high_entropy_hex() {
        let a = generate_web_token();
        let b = generate_web_token();
        assert_eq!(a.len(), 64, "{a}");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        assert!(b.chars().all(|c| c.is_ascii_hexdigit()), "{b}");
        assert_ne!(a, b, "two generated tokens must differ");
    }

    #[tokio::test]
    async fn token_cookie_and_query_login_and_health_asterisk_exemptions() {
        let app = token_app("s3cret-token");
        // Browser first login: GET /?token=<token> sets the HttpOnly SameSite=Strict cookie.
        let login = Request::builder()
            .uri("/?token=s3cret-token")
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(login).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        assert_eq!(
            set_cookie.as_deref(),
            Some("oxsy_token=s3cret-token; HttpOnly; SameSite=Strict; Path=/")
        );

        // Wrong query token on a static page does not set a cookie and the page still loads.
        let bad_login = Request::builder()
            .uri("/?token=wrong")
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(bad_login).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key(header::SET_COOKIE));

        // The cookie authenticates subsequent same-origin API requests (GET and POST).
        let req = Request::builder()
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("cookie", "theme=dark; oxsy_token=s3cret-token")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        let req = Request::builder()
            .method("POST")
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("content-type", "application/json")
            .header("cookie", "oxsy_token=s3cret-token")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
        // A wrong cookie still fails.
        let req = Request::builder()
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("cookie", "oxsy_token=wrong")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::UNAUTHORIZED);

        // API request with ?token= also sets the cookie on the API response.
        let req = Request::builder()
            .uri("/api/meta?token=s3cret-token")
            .header("host", "127.0.0.1:18080")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::SET_COOKIE)
                .and_then(|value| value.to_str().ok()),
            Some("oxsy_token=s3cret-token; HttpOnly; SameSite=Strict; Path=/")
        );

        // /api/health* endpoints stay exempt from the token.
        for path in ["/api/health", "/api/health/live"] {
            let req = Request::builder()
                .uri(path)
                .header("host", "127.0.0.1:18080")
                .body(Body::empty())
                .unwrap();
            assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK, "{path}");
        }
        assert!(path_requires_web_token("/api/meta"));
        assert!(path_requires_web_token("/api/sessions/x/permission"));
        assert!(!path_requires_web_token("/api/health"));
        assert!(!path_requires_web_token("/api/healthz"));
        assert!(!path_requires_web_token("/api/health/live"));
        assert!(!path_requires_web_token("/api/health/ready"));

        // OPTIONS preflight is exempt even without a token (whitelisted origin).
        let preflight = Request::builder()
            .method("OPTIONS")
            .uri("/api/meta")
            .header("host", "127.0.0.1:18080")
            .header("origin", "http://localhost:3000")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.clone().oneshot(preflight).await.unwrap().status(), StatusCode::NO_CONTENT);
    }

    #[test]
    fn required_token_mode_generates_persists_and_reuses_a_0600_token_file() {
        let dir = crate::agents::testing::TempDir::new("web-token-required");
        let file = dir.path().join("home").join("web-token");

        // Optional mode without any configured token stays disabled.
        assert_eq!(resolve_web_access_token(false, None, Some(&file)).unwrap(), None);
        assert!(!file.exists());

        // Required mode generates, persists with 0600 and returns the token.
        let resolved = resolve_web_access_token(true, None, Some(&file))
            .unwrap()
            .expect("required mode must produce a token");
        assert!(resolved.generated);
        assert_eq!(resolved.persisted_path.as_deref(), Some(file.as_path()));
        assert_eq!(resolved.token.len(), 64);
        let on_disk = std::fs::read_to_string(&file).unwrap();
        assert_eq!(on_disk.trim(), resolved.token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "auto-generated token file must be mode 0600");
        }
        // The generated token loads back through the normal loader.
        assert_eq!(load_web_token(None, Some(file.as_path())).as_deref(), Some(resolved.token.as_str()));

        // Subsequent required startup reuses the persisted token instead of regenerating.
        let reused = resolve_web_access_token(true, None, Some(&file)).unwrap().unwrap();
        assert!(!reused.generated);
        assert_eq!(reused.token, resolved.token);
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), resolved.token);

        // An env token wins and is not overwritten into the file.
        let other = dir.path().join("other-web-token");
        let from_env = resolve_web_access_token(true, Some("env-secret"), Some(&other))
            .unwrap()
            .unwrap();
        assert!(!from_env.generated);
        assert_eq!(from_env.token, "env-secret");
        assert!(!other.exists());

        // Required mode without a persist path still returns a usable in-memory token.
        let memory_only = resolve_web_access_token(true, None, None).unwrap().unwrap();
        assert!(memory_only.generated);
        assert_eq!(memory_only.persisted_path, None);
        assert_eq!(memory_only.token.len(), 64);
    }
}

#[cfg(test)]
mod effective_model_limits_tests {
    use super::*;
    use crate::agents::testing::{ScriptedProvider, TempDir};
    use std::sync::Arc;

    #[test]
    fn effective_model_limits_synthesizes_agent_definition_models_with_override_precedence() {
        let dir = TempDir::new("web-agent-model-limits");
        let agents_dir = dir.path().join(".0xsy").join("agents");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::write(
            agents_dir.join("zcode.md"),
            "---\nname: zcode-worker\ndescription: test\nmodel: glm-5.1\ntools: read\n---\nPrompt.\n",
        )
        .unwrap();
        let cfg = Config {
            model: "configured-model".into(),
            cwd: dir.path().to_path_buf(),
            session_dir: Some(dir.path().join("sessions")),
            traffic_persist: false,
            sitemap_persist: false,
            browser_python: Some(dir.path().join("no-such-python").join("bin/python")),
            ..Config::default()
        };
        let state = WebState::new(
            cfg,
            Arc::new(ScriptedProvider::new(vec![])),
            Arc::new(ToolRegistry::new()),
            Arc::new(McpManager::empty()),
            None,
        );
        let expected = crate::providers::lookup_zcode_model_limits("glm-5.1").expect("glm-5.1 rule");
        let limits = state.effective_model_limits_for(&state.config_snapshot());
        let agent_limits = limits.get("glm-5.1").expect("agent definition model limits synthesized");
        assert_eq!(Some(agent_limits.context_window), expected.context_window);
        assert_eq!(agent_limits.max_output_tokens, expected.max_output_tokens);

        // Settings `model_limits` overrides still win over the synthesized entry.
        let mut overridden = state.config_snapshot();
        overridden.model_limits.insert(
            "glm-5.1".into(),
            crate::config::ModelLimits { context_window: 123_456, max_output_tokens: None },
        );
        let overridden_limits = state.effective_model_limits_for(&overridden);
        assert_eq!(
            overridden_limits.get("glm-5.1").map(|limits| limits.context_window),
            Some(123_456)
        );
    }
}
