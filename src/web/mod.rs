//! Web chat UI backend: static frontend serving + HTTP/SSE API over the agent loop.
//!
//! `oxsy web` starts a local axum server (default `127.0.0.1:8080`) exposing:
//!
//! * `GET /api/meta` — model, cwd, permission mode, tools, skills and agents;
//! * `GET /api/sessions`, `POST /api/sessions` — list / create sessions;
//! * `GET /api/sessions/{id}`, `DELETE /api/sessions/{id}` — inspect / delete a session;
//! * `POST /api/sessions/{id}/messages` — deliver a user message (`queue` / `interrupt`,
//!   idle sessions start immediately); returns `{"accepted": "started" | "queued"}` JSON;
//! * `POST /api/sessions/{id}/abort` — cooperatively cancel the current run;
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
//! Static files come from `--static-dir`, then `OXSY_WEB_DIR`, then `./web/out`. Unknown
//! paths fall back to `index.html` (client-side routing). When the directory does not exist
//! `/` answers with a short plain-text hint instead of an error.

pub mod api;
mod attachment_api;
pub(crate) mod browser_api;
mod config_api;
pub mod events;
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
use axum::http::{Uri, header};
use axum::response::{IntoResponse, Response};
use axum::Router;
use clap::Args;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use tokio::sync::Mutex as AsyncMutex;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};

/// Default bind host for `oxsy web`.
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Default bind port for `oxsy web`.
pub const DEFAULT_PORT: u16 = 8080;
/// Environment variable that overrides the static frontend directory.
pub const WEB_DIR_ENV: &str = "OXSY_WEB_DIR";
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
}

/// Shared state for all HTTP handlers.
pub struct WebState {
    /// Effective runtime configuration (never exposed wholesale to clients). Guarded by a
    /// `RwLock` so `PUT /api/config` can hot-update whitelisted fields for subsequent runs.
    pub config: RwLock<Config>,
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
            config: RwLock::new(config),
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
        };
        // Backfill project attribution for legacy vulnerabilities / traffic / sitemap sites
        // (idempotent; failures never block startup).
        state.migrate_project_data();
        state
    }

    /// Backfill `project_id` on legacy vulnerability / traffic / sitemap-site records:
    /// records mapping to a session inherit the session project; everything else falls back
    /// to the default project (traffic without a session stays unattributed). Idempotent —
    /// already-attributed records are left untouched. Safe to call more than once.
    pub fn migrate_project_data(&self) {
        let session_dir = self.session_dir.clone();
        let projects = Arc::clone(&self.projects);
        let default_id = self.projects.default_project_id();

        // Vulnerabilities: session → project, otherwise default project.
        let vulns = self.browser_pool.vuln_store();
        let session_dir_v = session_dir.clone();
        let projects_v = Arc::clone(&projects);
        let default_v = default_id.clone();
        let v_changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vulns.migrate_projects(|record| {
                record
                    .session_id
                    .as_deref()
                    .and_then(|sid| projects_v.project_for_session(&session_dir_v, sid))
                    .or_else(|| default_v.clone())
            })
        }))
        .unwrap_or_else(|_| {
            tracing::warn!("vulnerability project migration failed; continuing");
            0
        });

        // Traffic: session → project, otherwise default project (legacy unattributed data).
        let session_dir_t = session_dir.clone();
        let projects_t = Arc::clone(&projects);
        let default_t = default_id.clone();
        let t_changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.traffic.migrate_projects(|session_id| {
                session_id
                    .and_then(|sid| projects_t.project_for_session(&session_dir_t, sid))
                    .or_else(|| default_t.clone())
            })
        }))
        .unwrap_or_else(|_| {
            tracing::warn!("traffic project migration failed; continuing");
            0
        });

        // Sitemap sites: session → project, otherwise the default project (matches the
        // documented "unmappable sites fall back to the default project" migration rule).
        let session_dir_s = session_dir.clone();
        let projects_s = Arc::clone(&projects);
        let default_s = default_id.clone();
        let s_changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.browser_pool.sitemap_store().migrate_projects(|session_id| {
                session_id
                    .and_then(|sid| projects_s.project_for_session(&session_dir_s, sid))
                    .or_else(|| default_s.clone())
            })
        }))
        .unwrap_or_else(|_| {
            tracing::warn!("sitemap project migration failed; continuing");
            0
        });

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

    /// Replace the effective runtime configuration (used by `PUT /api/config`).
    pub fn set_config(&self, config: Config) {
        *self
            .config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = config;
    }

    /// Catalog exposed by `GET /api/meta`: the fetched entries plus the configured model when
    /// the gateway catalog does not list it.
    pub fn model_catalog(&self) -> Vec<ModelCatalogEntry> {
        let mut entries = self.models.clone();
        let cfg = self.config_snapshot();
        ensure_configured_model(&mut entries, &cfg.model);
        entries
    }

    /// Effective project id for a session's metadata: the meta's `project_id` when it points
    /// at an existing project, otherwise the default project (legacy / unassigned sessions).
    pub(crate) fn session_project_id(
        &self,
        meta: Option<&crate::session_meta::SessionMeta>,
    ) -> Option<String> {
        meta.and_then(|meta| meta.project_id.as_deref())
            .filter(|project_id| self.projects.get(project_id).is_some())
            .map(str::to_string)
            .or_else(|| self.projects.default_project_id())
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

/// Build the axum application (API + static frontend) for `state`.
pub fn router(state: Arc<WebState>) -> Router {
    let static_dir = state
        .static_dir
        .as_deref()
        .filter(|dir| dir.is_dir())
        .map(Path::to_path_buf);
    let api = Router::new()
        .merge(session_api::router())
        .merge(project_api::router())
        .merge(attachment_api::router())
        .merge(config_api::router())
        .merge(tasks_api::router())
        .merge(usage_api::router())
        .merge(crate::sitemap::http::router())
        .merge(mcp_api::router())
        .merge(api::router())
        .layer(CorsLayer::permissive());
    let app = Router::new().merge(api).with_state(state);
    match static_dir {
        Some(dir) => {
            let index = dir.join("index.html");
            let serve = ServeDir::new(dir).fallback(ServeFile::new(index));
            app.fallback_service(serve)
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
    mcp.attach_tool_registry(&tools);
    crate::mcp::slash::register_active_manager(Arc::clone(&mcp));
    let state = Arc::new(WebState::new(config, llm, tools, mcp, static_dir).with_models(models));
    state.browser_pool.spawn_idle_sweeper(idle_timeout_ms);
    let app = router(Arc::clone(&state));
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|err| format!("cannot bind web server to {addr}: {err}"))?;
    let local = listener
        .local_addr()
        .map(|addr| addr.to_string())
        .unwrap_or(addr);
    eprintln!("oxsy web: listening on http://{local}");
    axum::serve(listener, app)
        .await
        .map_err(|err| format!("web server error: {err}"))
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
