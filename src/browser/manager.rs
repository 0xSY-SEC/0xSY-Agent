//! [`BrowserManager`]: lifecycle owner of one browser sidecar + Chrome session per `oxsy web`
//! process (shared by the native `browser` tool and `/api/browser/status`).
//!
//! * Lazily spawns the sidecar (`[python_bin, "-m", "oxsy_browser"]`) and calls `start` on the
//!   first browser tool call. `status()` never spawns anything.
//! * Sidecar calls are serialized by an async mutex because one browser session is stateful.
//! * `act` / `state` results update the cached `url` / `title` / `running` / `cdp_url`.
//! * Crash / broken pipe auto-restarts the sidecar at most once per `request` call (never loops).
//! * Timeouts fail the call with `BrowserError::Timeout` and kill the hung sidecar so the next
//!   call restarts it cleanly.

use crate::browser::client::{SidecarClient, SidecarLaunch, is_soft_timeout_method};
use crate::browser::{BrowserError, BrowserStatus, resolve_browser_dir, resolve_python_bin};
use crate::config::{Config, DEFAULT_BROWSER_START_TIMEOUT_MS, DEFAULT_BROWSER_TIMEOUT_MS};
use crate::traffic::{TrafficConfig, TrafficStore};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

/// Configuration for one [`BrowserManager`].
#[derive(Debug, Clone)]
pub struct BrowserManagerConfig {
    pub enabled: bool,
    pub cwd: PathBuf,
    pub static_dir: Option<PathBuf>,
    /// `browser_dir` override (`OXSY_BROWSER_DIR` / settings).
    pub browser_dir: Option<PathBuf>,
    /// `python_bin` override (`OXSY_BROWSER_PYTHON` / settings).
    pub python_bin: Option<PathBuf>,
    pub headless: bool,
    pub cdp_url: Option<String>,
    /// Per-action timeout for `act` / `state` (default 45s).
    pub action_timeout: Duration,
    /// Sidecar launch + `start` timeout (default 90s).
    pub start_timeout: Duration,
    /// Directory passed to sidecar `start` as `screenshot_dir` (`<tool_output_dir>/browser`).
    pub screenshot_dir: PathBuf,
    pub traffic: TrafficConfig,
    /// Test hook: full argv override (`[program, arg1, ...]`) instead of `[python, "-m", "oxsy_browser"]`.
    pub launch_argv: Option<Vec<String>>,
    /// Extra environment variables passed to the sidecar child.
    pub extra_env: Vec<(String, String)>,
    /// Chrome user data directory (`start` `user_data_dir`; `None` -> sidecar temp profile).
    pub user_data_dir: Option<PathBuf>,
    /// Sidecar-managed profiles root (`start` `profiles_root`): only directories inside this
    /// root may receive the `.oxsy-sidecar-profile` marker for legacy-profile cleanup.
    pub profiles_root: Option<PathBuf>,
    /// Pool instance key used to tag traffic (`instance_key` on TrafficSummary).
    pub instance_key: Option<String>,
    /// Session id used to tag traffic (`session_id` on TrafficSummary).
    pub session_id: Option<String>,
    /// Project id used to tag traffic (`project_id` on TrafficSummary).
    pub project_id: Option<String>,
    /// Domain allow/block + SSRF settings passed to sidecar `start` and used by tools.
    pub policy: crate::browser::policy::BrowserPolicyConfig,
    /// Project/session scope hard gate forwarded to the sidecar as `start.scope` and updated
    /// with `set_policy` when it changes while running (BUG-26).
    pub scope: Option<crate::scope::ScopePolicy>,
    /// Sensitive values merged with `OXSY_SECRET_*` env vars for `start` `sensitive_data` (never logged).
    pub sensitive_data: std::collections::BTreeMap<String, String>,
    /// Max tabs per sidecar browser instance (passed as `start` `max_tabs`, default 16).
    pub max_tabs: u32,
    /// Pool-level limits carried on the template config (used by `BrowserPool`).
    pub pool_max_instances: usize,
    pub pool_idle_timeout_ms: u64,
}

impl Default for BrowserManagerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cwd: PathBuf::from("."),
            static_dir: None,
            browser_dir: None,
            python_bin: None,
            headless: true,
            cdp_url: None,
            action_timeout: Duration::from_millis(DEFAULT_BROWSER_TIMEOUT_MS),
            start_timeout: Duration::from_millis(DEFAULT_BROWSER_START_TIMEOUT_MS),
            screenshot_dir: crate::config::tool_output_dir().join("browser"),
            traffic: TrafficConfig::default(),
            launch_argv: None,
            extra_env: Vec::new(),
            user_data_dir: None,
            profiles_root: None,
            instance_key: None,
            session_id: None,
            project_id: None,
            policy: crate::browser::policy::BrowserPolicyConfig::default(),
            scope: None,
            sensitive_data: std::collections::BTreeMap::new(),
            max_tabs: crate::config::DEFAULT_BROWSER_MAX_TABS,
            pool_max_instances: crate::config::DEFAULT_BROWSER_MAX_INSTANCES,
            pool_idle_timeout_ms: crate::config::DEFAULT_BROWSER_IDLE_TIMEOUT_MS,
        }
    }
}

impl BrowserManagerConfig {
    pub fn from_config(cfg: &Config, static_dir: Option<PathBuf>) -> Self {
        Self {
            enabled: cfg.browser_enabled,
            cwd: cfg.cwd.clone(),
            static_dir,
            browser_dir: cfg.browser_dir.clone(),
            python_bin: cfg.browser_python.clone(),
            headless: cfg.browser_headless,
            cdp_url: cfg.browser_cdp_url.clone(),
            action_timeout: Duration::from_millis(cfg.browser_timeout_ms.max(1)),
            start_timeout: Duration::from_millis(cfg.browser_start_timeout_ms.max(1)),
            screenshot_dir: crate::config::tool_output_dir().join("browser"),
            traffic: TrafficConfig::from_config(cfg),
            launch_argv: None,
            extra_env: Vec::new(),
            user_data_dir: None,
            profiles_root: None,
            instance_key: None,
            session_id: None,
            project_id: None,
            policy: crate::browser::policy::BrowserPolicyConfig::from(cfg),
            scope: None,
            sensitive_data: cfg.sensitive_data.clone(),
            max_tabs: cfg.browser_max_tabs,
            pool_max_instances: cfg.browser_max_instances,
            pool_idle_timeout_ms: cfg.browser_idle_timeout_ms,
        }
    }

    pub fn resolved_browser_dir(&self) -> PathBuf {
        resolve_browser_dir(self.browser_dir.as_deref(), &self.cwd, self.static_dir.as_deref())
    }

    pub fn resolved_python_bin(&self) -> PathBuf {
        resolve_python_bin(self.python_bin.as_deref(), &self.resolved_browser_dir())
    }

    /// Whether the sidecar Python binary (and module, when using the standard launch command)
    /// appears present on disk / PATH. Pure filesystem lookup — never spawns a process.
    pub fn is_available(&self) -> bool {
        if let Some(argv) = &self.launch_argv {
            let Some(program) = argv.first() else { return false };
            return binary_exists(&PathBuf::from(program));
        }
        let python = self.resolved_python_bin();
        binary_exists(&python)
    }
}

/// Whether `bin` names an existing file (or is found on `PATH` when given as a bare name).
pub fn binary_exists(bin: &Path) -> bool {
    if bin.is_file() {
        return true;
    }
    if bin.components().count() == 1 {
        let Some(path_var) = std::env::var_os("PATH") else { return false };
        for dir in std::env::split_paths(&path_var) {
            if dir.join(bin).is_file() {
                return true;
            }
        }
    }
    false
}

struct CachedStatus {
    running: bool,
    url: Option<String>,
    title: Option<String>,
    cdp_url: Option<String>,
    error: Option<String>,
    control_mode: String,
}

struct Inner {
    client: Option<Arc<SidecarClient>>,
    started: bool,
    cdp_url: Option<String>,
    /// Scope policy last confirmed on the running sidecar (`None` = no scope enforced).
    scope_sent: Option<crate::scope::ScopePolicy>,
    /// URL/SSRF policy last confirmed on the running sidecar (`block_private`, allow/block lists).
    policy_sent: Option<crate::browser::policy::BrowserPolicyConfig>,
}

/// Stateful browser session manager (per `oxsy web` process, or a process-wide default in CLI).
pub struct BrowserManager {
    config: BrowserManagerConfig,
    traffic: Arc<TrafficStore>,
    /// Live owning project id used to tag captured traffic (mutable so the pool can adopt an
    /// explicit project onto an existing lazily-created instance).
    project_id: Arc<StdMutex<Option<String>>>,
    /// Live project/session scope forwarded to the sidecar (BUG-26).
    scope: Arc<StdMutex<Option<crate::scope::ScopePolicy>>>,
    /// Live URL/SSRF policy (updated by `PUT /api/config`; pushed to the sidecar on next request).
    policy: Arc<StdMutex<crate::browser::policy::BrowserPolicyConfig>>,
    status: Arc<StdMutex<CachedStatus>>,
    inner: AsyncMutex<Inner>,
    screencast_tx: tokio::sync::broadcast::Sender<Value>,
    control_tx: tokio::sync::watch::Sender<String>,
    last_used_ms: std::sync::atomic::AtomicU64,
    screencast_subs: std::sync::atomic::AtomicUsize,
    tabs_snapshot: Arc<StdMutex<Vec<Value>>>,
    /// In-flight request counter (`request` / `ensure_running`); the pool's idle sweeper skips
    /// instances with `in_flight > 0` so long actions are never mistaken for idle.
    in_flight: std::sync::atomic::AtomicUsize,
    /// Set once the pool has evicted/stopped this instance; new requests are rejected so a
    /// request racing the sweep cannot restart Chrome on an instance that is being removed.
    stopping: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for BrowserManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserManager")
            .field("screenshot_dir", &self.config.screenshot_dir)
            .finish()
    }
}

impl BrowserManager {
    pub fn new(config: BrowserManagerConfig) -> Self {
        let traffic = Arc::new(TrafficStore::new(config.traffic));
        Self::with_traffic_store(config, traffic)
    }

    pub fn with_traffic_store(config: BrowserManagerConfig, traffic: Arc<TrafficStore>) -> Self {
        let project_id = Arc::new(StdMutex::new(config.project_id.clone()));
        let scope = Arc::new(StdMutex::new(config.scope.clone()));
        let policy = Arc::new(StdMutex::new(config.policy.clone()));
        Self {
            config,
            traffic,
            project_id,
            scope,
            policy,
            status: Arc::new(StdMutex::new(CachedStatus {
                running: false,
                url: None,
                title: None,
                cdp_url: None,
                error: None,
                control_mode: "agent".to_string(),
            })),
            inner: AsyncMutex::new(Inner {
                client: None,
                started: false,
                cdp_url: None,
                scope_sent: None,
                policy_sent: None,
            }),
            screencast_tx: tokio::sync::broadcast::channel(128).0,
            control_tx: tokio::sync::watch::channel("agent".to_string()).0,
            last_used_ms: std::sync::atomic::AtomicU64::new(crate::traffic::now_unix_ms()),
            screencast_subs: std::sync::atomic::AtomicUsize::new(0),
            tabs_snapshot: Arc::new(StdMutex::new(Vec::new())),
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            stopping: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn config(&self) -> &BrowserManagerConfig {
        &self.config
    }

    pub fn traffic_store(&self) -> Arc<TrafficStore> {
        Arc::clone(&self.traffic)
    }

    /// Current owning project id tagged on captured traffic (`None` = unattributed).
    pub fn project_id(&self) -> Option<String> {
        self.project_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Adopt an explicit owning project for subsequently captured traffic. No-op for a blank
    /// id; kept simple (last explicit project wins) so the pool can retag a lazily-created
    /// instance when a caller supplies the active project.
    pub fn set_project_id(&self, project_id: &str) {
        let project = project_id.trim();
        if project.is_empty() {
            return;
        }
        *self.project_id.lock().unwrap_or_else(|p| p.into_inner()) = Some(project.to_string());
    }

    /// Set (or clear) the project/session scope policy forwarded to the sidecar. Applied as
    /// `start.scope` on the next start and via the `set_policy` RPC when already running.
    pub fn set_scope(&self, scope: Option<crate::scope::ScopePolicy>) {
        *self.scope.lock().unwrap_or_else(|p| p.into_inner()) = scope;
    }

    /// Current scope policy forwarded to the sidecar.
    pub fn scope(&self) -> Option<crate::scope::ScopePolicy> {
        self.scope.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Current URL/SSRF policy (pre-checks and sidecar enforcement).
    pub fn policy_config(&self) -> crate::browser::policy::BrowserPolicyConfig {
        self.policy.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Replace the live URL/SSRF policy; the next sidecar request pushes it via `set_policy`.
    pub fn set_policy_config(&self, policy: crate::browser::policy::BrowserPolicyConfig) {
        *self.policy.lock().unwrap_or_else(|p| p.into_inner()) = policy;
    }

    pub fn screenshot_dir(&self) -> &Path {
        &self.config.screenshot_dir
    }

    /// Non-blocking cached status read; **never** launches Chrome or the sidecar.
    pub fn status(&self) -> BrowserStatus {
        let available = self.config.is_available();
        let s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        BrowserStatus {
            available,
            running: s.running,
            url: s.url.clone(),
            title: s.title.clone(),
            cdp_url: s.cdp_url.clone(),
            error: s.error.clone(),
        }
    }

    /// Shut down the sidecar and Chrome session cleanly (alias for [`Self::stop`]).
    pub async fn shutdown(&self) {
        self.stop().await;
    }

    /// Stop Chrome via sidecar `stop` RPC (best-effort) and terminate the sidecar process.
    pub async fn stop(&self) {
        let mut inner = self.inner.lock().await;
        if let Some(client) = inner.client.take() {
            if client.is_alive() {
                let _ = client.request("stop", serde_json::json!({}), Duration::from_secs(8)).await;
                client.terminate("browser manager stop", Duration::from_secs(5)).await;
            } else {
                client.kill("browser manager stop (client already dead)");
            }
        }
        inner.started = false;
        inner.cdp_url = None;
        inner.scope_sent = None;
        inner.policy_sent = None;
        {
            let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
            s.running = false;
            s.cdp_url = None;
            s.error = None;
        }
        self.set_control_mode("agent");
    }

    pub fn touch_last_used(&self) {
        self.last_used_ms.store(crate::traffic::now_unix_ms(), std::sync::atomic::Ordering::SeqCst);
    }

    /// Number of requests currently executing on this manager.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Reject new requests (called by the pool before removing/stopping an instance).
    pub fn mark_stopping(&self) {
        self.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn clear_stopping(&self) {
        self.stopping.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Atomically mark this instance as stopping only when it has no in-flight requests.
    /// Ordering pairs with [`InFlightGuard`]: a concurrent `begin_in_flight` either observes
    /// `stopping=true` and backs out, or this sees `in_flight>0` and rolls back.
    pub fn try_mark_stopping_if_idle(&self) -> bool {
        if self
            .stopping
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            return false;
        }
        if self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            self.stopping.store(false, std::sync::atomic::Ordering::SeqCst);
            return false;
        }
        true
    }

    /// RAII in-flight request guard; dropping it decrements the counter and refreshes
    /// `last_used_ms` (requests count as activity until completion, not only at start).
    fn begin_in_flight(&self) -> Result<InFlightGuard<'_>, BrowserError> {
        self.in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.stopping.load(std::sync::atomic::Ordering::SeqCst) {
            self.in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return Err(BrowserError::Rpc(
                "browser instance is stopping/evicted; retry to use a fresh instance".to_string(),
            ));
        }
        Ok(InFlightGuard { manager: self })
    }

    pub fn last_used_ms(&self) -> u64 {
        self.last_used_ms.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Non-blocking cached tabs/bindings snapshot shaped as
    /// `[{"target_id","owner","url","title"}]` for `/api/browser/status` (`[]` when not running
    /// or nothing cached — never calls sidecar).
    pub fn tabs_snapshot(&self) -> Vec<Value> {
        if !self.is_running() {
            return Vec::new();
        }
        self.tabs_snapshot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Explicitly query sidecar `bindings` RPC and refresh the cached snapshot. Tolerates
    /// sidecars without `bindings` support (returns current cached snapshot).
    pub async fn refresh_bindings_now(&self) -> Vec<Value> {
        match self.request("bindings", json!({}), Some(Duration::from_secs(5))).await {
            Ok(res) => {
                if let Some(arr) = res.get("bindings").and_then(Value::as_array) {
                    let normalized = normalize_tabs_snapshot(arr, None);
                    *self.tabs_snapshot.lock().unwrap_or_else(|p| p.into_inner()) = normalized;
                }
            }
            Err(_) => {
                // Tolerate missing RPC -> keep existing cached snapshot.
            }
        }
        self.tabs_snapshot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn is_running(&self) -> bool {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).running
    }

    pub fn control_mode(&self) -> String {
        self.status.lock().unwrap_or_else(|p| p.into_inner()).control_mode.clone()
    }

    pub fn set_control_mode(&self, mode: &str) {
        {
            let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
            s.control_mode = mode.to_string();
        }
        self.control_tx.send_replace(mode.to_string());
    }

    pub fn subscribe_screencast(&self) -> tokio::sync::broadcast::Receiver<Value> {
        self.screencast_tx.subscribe()
    }

    pub fn subscribe_control_mode(&self) -> tokio::sync::watch::Receiver<String> {
        self.control_tx.subscribe()
    }

    pub fn screencast_subscribers(&self) -> usize {
        self.screencast_subs.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn add_screencast_subscriber(&self) {
        self.screencast_subs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn remove_screencast_subscriber(&self) -> usize {
        let prev = self.screencast_subs.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        prev.saturating_sub(1)
    }

    pub async fn stop_screencast_if_idle(&self) {
        if self.screencast_subscribers() == 0 && self.is_running() {
            let _ = self
                .request("screencast_stop", serde_json::json!({}), Some(Duration::from_secs(10)))
                .await;
        }
    }

    pub async fn ensure_running(&self) -> Result<(), BrowserError> {
        let _guard = self.begin_in_flight()?;
        self.touch_last_used();
        let mut inner = self.inner.lock().await;
        self.ensure_started(&mut inner).await
    }

    /// Switch control mode via sidecar `takeover` RPC and update local cached mode.
    pub async fn takeover(&self, mode: &str) -> Result<Value, BrowserError> {
        let res = self
            .request("takeover", serde_json::json!({"mode": mode}), Some(Duration::from_secs(30)))
            .await?;
        self.set_control_mode(mode);
        if mode == "human" {
            // Best-effort: refresh cached url/title/tabs right after entering human control so
            // `/api/browser/status` and the live-view modal see real page info immediately.
            let _ = self
                .request("view", serde_json::json!({"action": "state"}), Some(Duration::from_secs(5)))
                .await;
        }
        Ok(res)
    }

    /// Per-request budget for a sidecar call. The sidecar enforces its own (shorter) per-action
    /// timeouts and returns a JSON-RPC error, so the Rust timeout is always at least the sidecar
    /// budget + a grace margin: ordinary action timeouts never kill Chrome, only a truly wedged
    /// sidecar hits the hard Rust timeout.
    fn effective_timeout(&self, method: &str, params: &Value) -> Duration {
        let base = self.config.action_timeout;
        let budget = match method {
            "act" => match params.get("action").and_then(Value::as_str).unwrap_or("") {
                "wait" => {
                    let secs = params
                        .get("seconds")
                        .and_then(Value::as_f64)
                        .unwrap_or(2.0)
                        .clamp(0.0, 300.0);
                    Duration::from_secs_f64(secs) + Duration::from_secs(20)
                }
                "evaluate_js" | "evaluate_js_raw" | "extract" => Duration::from_secs(45),
                "download" | "screenshot" => Duration::from_secs(75),
                "get_state" => Duration::from_secs(75),
                _ => Duration::from_secs(105),
            },
            "state" => Duration::from_secs(75),
            // Aligned with the sidecar view RPC budget (20s write / 4s state + grace).
            "view" => Duration::from_secs(25),
            "takeover" => Duration::from_secs(35),
            "start" => self.config.start_timeout,
            "bindings" | "ping" | "screencast_stop" => Duration::from_secs(10),
            _ => Duration::from_secs(45),
        };
        base.max(budget)
    }

    /// Run one sidecar JSON Lines method (`act`, `state`, `tabs`, ...) with optional timeout.
    ///
    /// The lifecycle mutex is only held while resolving/starting the sidecar client; concurrent
    /// requests (e.g. HITL `view`/`input`/`takeover` while a long `wait` action is running) share
    /// the same client and are correlated by request id.
    pub async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, BrowserError> {
        self.request_cancellable(method, params, timeout, None).await
    }

    /// Like [`Self::request`], but observes a cooperative cancel flag across the whole call:
    /// while waiting for the browser instance/sidecar to become ready and while waiting for
    /// the sidecar to finish. Cancelling during startup drops the freshly spawned client
    /// (terminating its process group); cancelling an in-flight RPC sends the sidecar a
    /// request-id-scoped `cancel` without killing the browser or affecting other tabs.
    pub async fn request_cancellable(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Value, BrowserError> {
        if crate::browser::cancel_requested(cancel.as_ref()) {
            return Err(BrowserError::Cancelled);
        }
        if method == "act" && self.control_mode() == "human" {
            let action = params.get("action").and_then(Value::as_str).unwrap_or("");
            if action != "get_state" {
                return Err(BrowserError::Rpc(
                    "browser is under user control (human takeover); call takeover mode agent to release"
                        .to_string(),
                ));
            }
        }
        let timeout = timeout.unwrap_or_else(|| self.effective_timeout(method, &params));
        // Count this request as in-flight until it finishes (RAII): the pool idle sweeper
        // skips instances with in-flight work and `last_used_ms` is refreshed on completion.
        let _in_flight = self.begin_in_flight()?;
        self.touch_last_used();
        let prepare = async {
            let mut inner = self.inner.lock().await;
            self.ensure_started(&mut inner).await?;
            let desired_scope = self.scope();
            let desired_policy = self.policy_config();
            let policy_changed = inner.policy_sent.as_ref() != Some(&desired_policy);
            if inner.started && (inner.scope_sent != desired_scope || policy_changed) {
                // Scope or URL/SSRF policy changed while the sidecar is running: push the full
                // policy tuple via `set_policy` (fail closed — never run a request under a
                // stale policy).
                let client = inner.client.clone().expect("ensure_started populated client");
                let params = policy_update_params(&desired_policy, desired_scope.as_ref());
                client
                    .request("set_policy", params, Duration::from_secs(10))
                    .await?;
                inner.scope_sent = desired_scope;
                inner.policy_sent = Some(desired_policy);
            }
            Ok::<Arc<SidecarClient>, BrowserError>(
                inner.client.clone().expect("ensure_started populated client"),
            )
        };
        let client = match crate::browser::wait_or_cancel(prepare, cancel.as_ref()).await {
            Some(Ok(client)) => client,
            Some(Err(err)) => return Err(err),
            None => return Err(BrowserError::Cancelled),
        };
        let req_owner = params.get("owner").and_then(Value::as_str).map(str::to_string);
        match client
            .request_cancellable(method, params.clone(), timeout, cancel.clone(), req_owner.as_deref())
            .await
        {
            Ok(res) => {
                if crate::browser::cancel_requested(cancel.as_ref()) {
                    return Err(BrowserError::Cancelled);
                }
                match check_act_ok(res) {
                    Ok(value) => {
                        self.after_success(&client, method, &value, req_owner.as_deref()).await;
                        Ok(value)
                    }
                    Err(err) => Err(err),
                }
            }
            Err(first_err) => {
                if matches!(first_err, BrowserError::Cancelled) {
                    return Err(first_err);
                }
                if !matches!(first_err, BrowserError::Transport(_)) {
                    if matches!(first_err, BrowserError::Timeout { .. }) {
                        if is_soft_timeout_method(method) {
                            // View/input control RPCs: do not terminate the sidecar (and Chrome
                            // shared by other owners). Ask the sidecar to stop loading / cancel
                            // and keep the browser alive.
                            let cancel_client = Arc::clone(&client);
                            let _ = cancel_client
                                .request("cancel", json!({}), Duration::from_secs(2))
                                .await;
                            return Err(first_err);
                        }
                        // Last-resort hard timeout (sidecar wedged past its own budget): drop the
                        // client so the next call starts a clean sidecar/Chrome.
                        let mut inner = self.inner.lock().await;
                        if inner.client.as_ref().is_some_and(|c| Arc::ptr_eq(c, &client)) {
                            self.mark_not_running(Some(first_err.to_string()));
                            inner.client = None;
                            inner.started = false;
                            inner.cdp_url = None;
                            inner.scope_sent = None;
        inner.policy_sent = None;
                        }
                    }
                    return Err(first_err);
                }
                // Sidecar crashed / pipe closed: restart at most once for this call. Another
                // concurrent request may already have replaced the client, in which case reuse it.
                let restarted_client = {
                    let mut inner = self.inner.lock().await;
                    if inner.client.as_ref().is_some_and(|c| Arc::ptr_eq(c, &client)) {
                        self.mark_not_running(Some(format!("browser sidecar crashed: {first_err}")));
                        if let Some(dead) = inner.client.take() {
                            dead.kill("sidecar crashed");
                        }
                        inner.started = false;
                        inner.cdp_url = None;
                        inner.scope_sent = None;
        inner.policy_sent = None;
                        match self.ensure_started(&mut inner).await {
                            Ok(()) => Ok(inner.client.clone().expect("restarted client")),
                            Err(restart_err) => {
                                let msg = format!(
                                    "browser sidecar crashed ({first_err}) and failed to restart: {restart_err}"
                                );
                                self.mark_not_running(Some(msg.clone()));
                                Err(BrowserError::Transport(msg))
                            }
                        }
                    } else if let Some(current) = inner.client.clone() {
                        Ok(current)
                    } else {
                        Err(BrowserError::Transport(format!(
                            "browser sidecar crashed ({first_err}) and no replacement is running"
                        )))
                    }
                };
                let restarted_client = match restarted_client {
                    Ok(c) => c,
                    Err(e) => return Err(e),
                };
                match restarted_client
                    .request_cancellable(method, params, timeout, cancel.clone(), req_owner.as_deref())
                    .await
                {
                    Ok(res) => {
                        if crate::browser::cancel_requested(cancel.as_ref()) {
                            return Err(BrowserError::Cancelled);
                        }
                        match check_act_ok(res) {
                            Ok(value) => {
                                self.after_success(&restarted_client, method, &value, req_owner.as_deref())
                                    .await;
                                Ok(value)
                            }
                            Err(err) => Err(err),
                        }
                    }
                    Err(second_err) => {
                        if matches!(second_err, BrowserError::Cancelled) {
                            return Err(second_err);
                        }
                        let mut inner = self.inner.lock().await;
                        if inner
                            .client
                            .as_ref()
                            .is_some_and(|c| Arc::ptr_eq(c, &restarted_client))
                        {
                            self.mark_not_running(Some(second_err.to_string()));
                            inner.client = None;
                            inner.started = false;
                            inner.cdp_url = None;
                            inner.scope_sent = None;
        inner.policy_sent = None;
                        }
                        let msg = format!(
                            "browser sidecar crashed and was restarted, but `{method}` still failed: {second_err}"
                        );
                        Err(BrowserError::Transport(msg))
                    }
                }
            }
        }
    }

    async fn after_success(
        &self,
        client: &Arc<SidecarClient>,
        method: &str,
        value: &Value,
        owner: Option<&str>,
    ) {
        let cdp_url = {
            let inner = self.inner.lock().await;
            inner.cdp_url.clone()
        };
        self.record_success(cdp_url.as_deref(), value);
        if matches!(method, "act" | "state" | "view") {
            update_tabs_cache_from_act(&self.tabs_snapshot, value, owner);
            if matches!(method, "act" | "state") {
                refresh_bindings_via_client(client, &self.tabs_snapshot, owner).await;
            }
        }
    }

    fn log_start_failure(&self, message: &str) {
        let context = crate::logs::LogContext {
            project_id: self.project_id(),
            session_id: self.config.session_id.clone(),
            task_id: None,
        };
        let summary: String = message.chars().take(300).collect();
        crate::logs::log_system(
            crate::logs::LogLevel::Error,
            "browser_start_failed",
            format!("浏览器启动失败：{summary}"),
            &context,
            json!({
                "error": message,
                "browser_dir": self.config.resolved_browser_dir().display().to_string(),
            }),
        );
    }

    fn mark_not_running(&self, error: Option<String>) {
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        s.running = false;
        s.cdp_url = None;
        if error.is_some() {
            s.error = error;
        }
    }

    fn record_success(&self, cdp_url: Option<&str>, res: &Value) {
        let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
        s.running = true;
        s.cdp_url = cdp_url.map(str::to_string).or_else(|| s.cdp_url.clone());
        if let Some(url) = res.get("url").and_then(Value::as_str) {
            s.url = Some(url.to_string());
        }
        if let Some(title) = res.get("title").and_then(Value::as_str) {
            s.title = Some(title.to_string());
        }
        if let Some(st) = res.get("state") {
            if let Some(url) = st.get("url").and_then(Value::as_str) {
                s.url = Some(url.to_string());
            }
            if let Some(title) = st.get("title").and_then(Value::as_str) {
                s.title = Some(title.to_string());
            }
        }
        s.error = None;
    }

    async fn ensure_started(&self, inner: &mut Inner) -> Result<(), BrowserError> {
        if !self.config.enabled {
            return Err(BrowserError::Unavailable(
                "browser tool is disabled (set browser_enabled=true or OXSY_BROWSER_ENABLED=1)"
                    .to_string(),
            ));
        }
        if inner.started
            && let Some(client) = inner.client.as_ref()
            && client.is_alive()
        {
            return Ok(());
        }
        if let Some(dead) = inner.client.take() {
            if dead.is_alive() {
                dead.terminate("replacing inactive browser sidecar", Duration::from_secs(4)).await;
            } else {
                dead.kill("replacing inactive browser sidecar");
            }
        }
        inner.started = false;
        inner.cdp_url = None;
        inner.scope_sent = None;
        inner.policy_sent = None;

        let browser_dir = self.config.resolved_browser_dir();
        if self.config.launch_argv.is_none() {
            let python_bin = self.config.resolved_python_bin();
            if !binary_exists(&python_bin) {
                let msg = format!(
                    "Browser sidecar is not available: Python interpreter not found at `{}`.\n\
                     To set up the browser sidecar, run:\n  cd {} && uv sync\n\
                     Or set OXSY_BROWSER_PYTHON to a Python interpreter with browser-use installed and OXSY_BROWSER_DIR to the `browser/` directory.",
                    python_bin.display(),
                    browser_dir.display()
                );
                self.mark_not_running(Some(msg.clone()));
                self.log_start_failure(&msg);
                return Err(BrowserError::Unavailable(msg));
            }
        }

        let launch = match &self.config.launch_argv {
            Some(argv) => {
                if argv.is_empty() {
                    return Err(BrowserError::Unavailable("empty browser launch_argv".into()));
                }
                SidecarLaunch {
                    program: PathBuf::from(&argv[0]),
                    args: argv[1..].to_vec(),
                    cwd: Some(self.config.cwd.clone()),
                    extra_env: self.config.extra_env.clone(),
                    python_path_prepend: None,
                }
            }
            None => SidecarLaunch {
                program: self.config.resolved_python_bin(),
                args: vec!["-m".to_string(), "oxsy_browser".to_string()],
                cwd: Some(browser_dir.clone()),
                extra_env: self.config.extra_env.clone(),
                python_path_prepend: Some(browser_dir.clone()),
            },
        };

        let traffic = Arc::clone(&self.traffic);
        let status_for_notify = Arc::clone(&self.status);
        let screencast_tx = self.screencast_tx.clone();
        let inst_session_id = self.config.session_id.clone();
        let inst_instance_key = self.config.instance_key.clone();
        let inst_project_id = Arc::clone(&self.project_id);
        let on_notification: Arc<dyn Fn(&str, &Value) + Send + Sync> =
            Arc::new(move |method, params| {
                let project = inst_project_id
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if method == "traffic" {
                    traffic.handle_notification_for_project(
                        params,
                        inst_session_id.as_deref(),
                        inst_instance_key.as_deref(),
                        project.as_deref(),
                    );
                } else if method == "traffic_ws" {
                    traffic.handle_ws_notification_for_project(
                        params,
                        inst_session_id.as_deref(),
                        inst_instance_key.as_deref(),
                        project.as_deref(),
                    );
                } else if method == "screencast" {
                    let _ = screencast_tx.send(params.clone());
                } else if method == "state" {
                    // Optional state push (tolerated if sidecar never sends it).
                    if let Ok(mut guard) = status_for_notify.lock() {
                        if let Some(u) = params.get("url").and_then(Value::as_str) {
                            guard.url = Some(u.to_string());
                        }
                        if let Some(t) = params.get("title").and_then(Value::as_str) {
                            guard.title = Some(t.to_string());
                        }
                    }
                }
            });

        let status_for_exit = Arc::clone(&self.status);
        let on_exit: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |reason| {
            let mut s = status_for_exit.lock().unwrap_or_else(|p| p.into_inner());
            s.running = false;
            s.cdp_url = None;
            s.control_mode = "agent".to_string();
            s.error = Some(reason.to_string());
        });

        let client = SidecarClient::spawn(&launch, on_notification, on_exit).map_err(|err| {
            let msg = format!("Failed to launch browser sidecar: {err}");
            self.mark_not_running(Some(msg.clone()));
            self.log_start_failure(&msg);
            BrowserError::Transport(msg)
        })?;

        // Verify protocol is alive before asking it to launch Chrome. Tolerate RPC-level
        // "unknown method" responses from minimal sidecars.
        match client.request("ping", json!({}), self.config.start_timeout).await {
            Ok(_) => {}
            Err(crate::browser::BrowserError::Rpc(msg)) => {
                tracing::debug!(%msg, "browser sidecar returned RPC error on ping; continuing to start");
            }
            Err(err) => {
                client
                    .terminate("ping failed", Duration::from_secs(4))
                    .await;
                let err_text = err.to_string();
                let msg = format!(
                    "Browser sidecar failed to start / respond to ping: {err_text}\n\
                     If `oxsy_browser` or `browser-use` is not installed, run:\n  cd {} && uv sync",
                    browser_dir.display()
                );
                self.mark_not_running(Some(msg.clone()));
                self.log_start_failure(&msg);
                return Err(BrowserError::Transport(msg));
            }
        }

        std::fs::create_dir_all(&self.config.screenshot_dir).map_err(|err| {
            let msg = format!(
                "Failed to create browser screenshot directory {}: {err}",
                self.config.screenshot_dir.display()
            );
            client.kill(&msg);
            self.mark_not_running(Some(msg.clone()));
            self.log_start_failure(&msg);
            BrowserError::Transport(msg)
        })?;
        if let Some(udd) = &self.config.user_data_dir {
            if let Err(err) = std::fs::create_dir_all(udd) {
                let msg = format!("Failed to create browser user_data_dir {}: {err}", udd.display());
                client.terminate(&msg, Duration::from_secs(3)).await;
                self.mark_not_running(Some(msg.clone()));
                self.log_start_failure(&msg);
                return Err(BrowserError::Transport(msg));
            }
        }
        let screenshot_dir = self.config.screenshot_dir.to_string_lossy().into_owned();
        let max_tabs = self.config.max_tabs;
        let user_data_dir = self
            .config
            .user_data_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let profiles_root = self
            .config
            .profiles_root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        // Merge settings sensitive_data with OXSY_SECRET_<NAME> env (env wins). Never log values.
        let mut secrets = self.config.sensitive_data.clone();
        for (k, v) in std::env::vars() {
            if let Some(name) = k.strip_prefix("OXSY_SECRET_") {
                if !name.is_empty() && !v.is_empty() {
                    secrets.insert(name.to_string(), v);
                }
            }
        }
        let upload_root = std::fs::canonicalize(&self.config.cwd)
            .unwrap_or_else(|_| self.config.cwd.clone());
        let scope = self.scope();
        let policy = self.policy_config();
        let scope_value = match &scope {
            Some(policy) => serde_json::to_value(policy).unwrap_or(Value::Null),
            None => Value::Null,
        };
        let start_params = json!({
            "headless": self.config.headless,
            "cdp_url": self.config.cdp_url,
            "user_data_dir": user_data_dir,
            "profiles_root": profiles_root,
            "screenshot_dir": screenshot_dir,
            "upload_root": upload_root,
            "capture_traffic": true,
            "script_max_body_bytes": self.config.traffic.script_max_body_bytes,
            "window_size": [1280, 800],
            "allow_domains": &policy.allow_domains,
            "block_domains": &policy.block_domains,
            "block_private": policy.block_private,
            "allow_metadata": policy.allow_metadata,
            "scope": scope_value,
            "sensitive_data": secrets,
            "max_tabs": max_tabs,
        });

        let start_result = client
            .request("start", start_params, self.config.start_timeout)
            .await;
        match start_result {
            Ok(res) => {
                let cdp_url = res
                    .get("cdp_url")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| self.config.cdp_url.clone());
                inner.cdp_url = cdp_url.clone();
                inner.started = true;
                inner.scope_sent = scope;
                inner.policy_sent = Some(policy);
                inner.client = Some(client);
                self.set_control_mode("agent");
                {
                    let mut s = self.status.lock().unwrap_or_else(|p| p.into_inner());
                    s.running = true;
                    s.cdp_url = cdp_url;
                    s.error = None;
                    if let Some(u) = res.get("url").and_then(Value::as_str) {
                        s.url = Some(u.to_string());
                    }
                    if let Some(t) = res.get("title").and_then(Value::as_str) {
                        s.title = Some(t.to_string());
                    }
                }
                Ok(())
            }
            Err(err) => {
                client
                    .terminate("browser sidecar `start` failed", Duration::from_secs(5))
                    .await;
                let msg = format!(
                    "Browser sidecar `start` failed: {err}\n\
                     Check the sidecar environment with: cd {} && uv sync",
                    browser_dir.display()
                );
                self.mark_not_running(Some(msg.clone()));
                self.log_start_failure(&msg);
                Err(BrowserError::Transport(msg))
            }
        }
    }
}

/// RAII in-flight request guard; decrements the manager's counter and refreshes `last_used_ms`
/// when the request completes (success, error or cancellation).
pub struct InFlightGuard<'a> {
    manager: &'a BrowserManager,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.manager
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.manager.touch_last_used();
    }
}

/// Full policy tuple for sidecar `set_policy` updates (same keys as `start`).
fn policy_update_params(
    policy: &crate::browser::policy::BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
) -> Value {
    let scope_value = match scope {
        Some(policy) => serde_json::to_value(policy).unwrap_or(Value::Null),
        None => Value::Null,
    };
    json!({
        "allow_domains": policy.allow_domains,
        "block_domains": policy.block_domains,
        "block_private": policy.block_private,
        "allow_metadata": policy.allow_metadata,
        "scope": scope_value,
    })
}

fn check_act_ok(res: Value) -> Result<Value, BrowserError> {
    if res.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = res
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("browser action failed")
            .to_string();
        return Err(BrowserError::Rpc(msg));
    }
    Ok(res)
}

fn normalize_tabs_snapshot(raw: &[Value], default_owner: Option<&str>) -> Vec<Value> {
    raw.iter()
        .take(100)
        .map(|t| {
            let target_id = t
                .get("target_id")
                .or_else(|| t.get("targetId"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let owner = t
                .get("owner")
                .and_then(Value::as_str)
                .unwrap_or(default_owner.unwrap_or("main"));
            let url = t.get("url").and_then(Value::as_str).unwrap_or("");
            let title = t.get("title").and_then(Value::as_str).unwrap_or("");
            json!({
                "target_id": target_id,
                "owner": owner,
                "url": url,
                "title": title,
            })
        })
        .collect()
}

fn update_tabs_cache_from_act(
    cache: &Arc<StdMutex<Vec<Value>>>,
    value: &Value,
    owner: Option<&str>,
) {
    if let Some(tabs) = value.get("tabs").and_then(Value::as_array) {
        *cache.lock().unwrap_or_else(|p| p.into_inner()) =
            normalize_tabs_snapshot(tabs, owner);
    }
}

async fn refresh_bindings_via_client(
    client: &Arc<SidecarClient>,
    cache: &Arc<StdMutex<Vec<Value>>>,
    default_owner: Option<&str>,
) {
    let params = match default_owner {
        Some(owner) if !owner.is_empty() => json!({"owner": owner}),
        _ => json!({}),
    };
    if let Ok(bres) = client.request("bindings", params, Duration::from_secs(3)).await {
        if let Some(arr) = bres.get("bindings").and_then(Value::as_array) {
            let normalized = normalize_tabs_snapshot(arr, default_owner);
            *cache.lock().unwrap_or_else(|p| p.into_inner()) = normalized;
        }
    }
}
