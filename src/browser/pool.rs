//! `BrowserPool` (E2): per-session / per-handle browser instance pool.
//!
//! * Pool key: `<session_id or "default">:<browser_session>` when `browser_session` is set,
//!   otherwise `<session_id or "default">`.
//! * Each `BrowserInstance` owns its own `BrowserManager` (independent sidecar child process
//!   and Chrome), its own persistent Chrome `user_data_dir`
//!   (`<oxsy_home>/browser/profiles/<safe-key>`) and its own `screenshot_dir`
//!   (`<tool_output_dir>/browser/<safe-key>`), while all instances push traffic into the
//!   pool's shared `TrafficStore` (tagged with `session_id` and `instance_key` = pool key).
//! * Pool instances are lazy: `get_or_create` does not spawn anything; the sidecar + Chrome
//!   start on the first browser request (or explicit `takeover` human / view stream connect).

use crate::browser::manager::{BrowserManager, BrowserManagerConfig};
use crate::browser::policy::BrowserPolicyConfig;
use crate::config::{Config, oxsy_home_dir, tool_output_dir};
use crate::traffic::{TrafficStore, now_unix_ms};
use crate::vulns::VulnStore;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

/// Sweeper check cadence: each tick reads the current idle timeout from the pool so
/// `PUT /api/config` changes apply without restarting the sweeper task.
const IDLE_SWEEPER_TICK: Duration = Duration::from_millis(500);

/// Escape `%` and `:` so pool-key components can never collide across the `/`-free separator
/// (e.g. session `A` + `browser_session` `B:c` vs session `A:B` + `c`). Safe ids (`[A-Za-z0-9._-]`)
/// are unchanged, keeping existing keys/`instance_key` values stable.
fn escape_key_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            _ => out.push(c),
        }
    }
    out
}

/// Valid `browser_session` handle charset: `[A-Za-z0-9._-]{1,128}`.
pub fn is_valid_browser_session_handle(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Compute the pool key from `session_id` and optional explicit `browser_session` handle.
///
/// Components are escaped (`%`/`:`), so `<sid>:<browser_session>` is unambiguous and cannot
/// collide for arbitrary inputs; regular ids keep the historical `<sid>:<handle>` shape.
pub fn pool_key(session_id: Option<&str>, browser_session: Option<&str>) -> String {
    let sid = escape_key_part(
        session_id.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("default"),
    );
    match browser_session.map(str::trim).filter(|s| !s.is_empty()) {
        Some(bs) => format!("{sid}:{}", escape_key_part(bs)),
        None => sid,
    }
}

/// Filesystem-safe stable directory name for a pool key (sanitized prefix + hash of full key).
pub fn safe_key_dirname(key: &str) -> String {
    let mut prefix: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .take(60)
        .collect();
    while prefix.starts_with('.') {
        prefix.remove(0);
    }
    if prefix.is_empty() {
        prefix.push_str("default");
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    let h = hasher.finish();
    format!("{prefix}-{:08x}", (h & 0xffff_ffff) as u32)
}

/// One pooled browser instance (its own sidecar + Chrome process + profile).
pub struct BrowserInstance {
    pub key: String,
    pub session_id: Option<String>,
    /// Owning project id tagged on traffic this instance captures (`None` = unattributed).
    pub project_id: Option<String>,
    /// Explicit `browser_session` handle (`None` for the default session pool key).
    pub browser_session: Option<String>,
    pub manager: Arc<BrowserManager>,
}

impl std::fmt::Debug for BrowserInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserInstance")
            .field("key", &self.key)
            .field("session_id", &self.session_id)
            .field("project_id", &self.project_id)
            .field("browser_session", &self.browser_session)
            .finish()
    }
}

impl BrowserInstance {
    pub fn idle_ms(&self) -> u64 {
        now_unix_ms().saturating_sub(self.manager.last_used_ms())
    }

    pub fn control_mode(&self) -> String {
        self.manager.control_mode()
    }

    pub fn touch(&self) {
        self.manager.touch_last_used();
    }
}

/// Session-aware pool of independent browser instances.
pub struct BrowserPool {
    instances: StdMutex<HashMap<String, Arc<BrowserInstance>>>,
    base_config: BrowserManagerConfig,
    policy: RwLock<BrowserPolicyConfig>,
    headless: AtomicBool,
    traffic: Arc<TrafficStore>,
    vulns: Arc<VulnStore>,
    profiles_root: PathBuf,
    screenshots_root: PathBuf,
    max_instances: usize,
    idle_timeout_ms: AtomicU64,
    create_lock: tokio::sync::Mutex<()>,
    sitemap_config: crate::sitemap::SitemapConfig,
    sitemap_store: std::sync::OnceLock<Arc<crate::sitemap::SiteMapStore>>,
    /// JSONL path used when lazily creating [`BrowserPool::assets_store`] (`None` = in-memory).
    assets_persist_path: Option<PathBuf>,
    assets_store: std::sync::OnceLock<Arc<crate::assets::AssetStore>>,
}

impl std::fmt::Debug for BrowserPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserPool")
            .field("profiles_root", &self.profiles_root)
            .field("screenshots_root", &self.screenshots_root)
            .finish()
    }
}

impl BrowserPool {
    pub fn new(
        base_config: BrowserManagerConfig,
        traffic: Arc<TrafficStore>,
        profiles_root: PathBuf,
        screenshots_root: PathBuf,
    ) -> Self {
        let policy = base_config.policy.clone();
        let max_instances = base_config.pool_max_instances;
        let idle_timeout_ms = base_config.pool_idle_timeout_ms;
        let headless = base_config.headless;
        Self {
            instances: StdMutex::new(HashMap::new()),
            base_config,
            policy: RwLock::new(policy),
            headless: AtomicBool::new(headless),
            traffic,
            vulns: Arc::new(VulnStore::new(None)),
            profiles_root,
            screenshots_root,
            max_instances,
            idle_timeout_ms: AtomicU64::new(idle_timeout_ms),
            create_lock: tokio::sync::Mutex::new(()),
            sitemap_config: crate::sitemap::SitemapConfig::default(),
            sitemap_store: std::sync::OnceLock::new(),
            assets_persist_path: None,
            assets_store: std::sync::OnceLock::new(),
        }
    }

    pub fn from_config(cfg: &Config, traffic: Arc<TrafficStore>, static_dir: Option<PathBuf>) -> Self {
        let mut base = BrowserManagerConfig::from_config(cfg, static_dir);
        let screenshots_root = tool_output_dir().join("browser");
        base.screenshot_dir = screenshots_root.clone();
        let home = oxsy_home_dir().unwrap_or_else(|| std::env::temp_dir().join("oxsy-home"));
        let profiles_root = home.join("browser").join("profiles");
        let mut pool = Self::new(base, traffic, profiles_root, screenshots_root);
        pool.vulns = Arc::new(VulnStore::new(if cfg.traffic_persist {
            Some(crate::vulns::default_vuln_persist_path())
        } else {
            None
        }));
        pool.sitemap_config = crate::sitemap::SitemapConfig::from_config(cfg);
        pool.assets_persist_path = Some(crate::assets::default_assets_persist_path());
        pool
    }

    pub fn traffic_store(&self) -> Arc<TrafficStore> {
        Arc::clone(&self.traffic)
    }

    /// Shared vulnerability/finding annotation store (`GET/POST/PATCH/DELETE /api/vulns*`
    /// and the `traffic_annotate` / `traffic_replay` / `traffic_get` / `traffic_query` tools).
    pub fn vuln_store(&self) -> Arc<VulnStore> {
        Arc::clone(&self.vulns)
    }

    /// Lazily create (once per pool) and return the shared site/JS URL roadmap store.
    pub fn sitemap_store(&self) -> Arc<crate::sitemap::SiteMapStore> {
        self.sitemap_store
            .get_or_init(|| {
                crate::sitemap::SiteMapStore::new(self.sitemap_config.clone(), Arc::clone(&self.traffic))
            })
            .clone()
    }

    /// Override the asset JSONL path used when the lazy asset store is first created.
    pub fn with_assets_persist_path(mut self, path: Option<PathBuf>) -> Self {
        self.assets_persist_path = path;
        self
    }

    /// Shared asset data layer store (created lazily; persistent only when an asset JSONL path
    /// is configured — production pools point at `<oxsy_home>/assets/assets.jsonl`).
    pub fn assets_store(&self) -> Arc<crate::assets::AssetStore> {
        self.assets_store
            .get_or_init(|| {
                let store = crate::assets::AssetStore::new(crate::assets::AssetStoreConfig::default());
                match self.assets_persist_path.clone() {
                    Some(path) => Arc::new(store.with_persist_path(path)),
                    None => Arc::new(store),
                }
            })
            .clone()
    }

    /// Install an explicit asset store before it is first accessed (tests / custom wiring).
    /// Returns `false` when a store was already created.
    pub fn install_assets_store(&self, store: Arc<crate::assets::AssetStore>) -> bool {
        self.assets_store.set(store).is_ok()
    }

    pub fn sitemap_config(&self) -> &crate::sitemap::SitemapConfig {
        &self.sitemap_config
    }

    pub fn policy_config(&self) -> BrowserPolicyConfig {
        self.policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replace the live URL/SSRF policy (`PUT /api/config`): applies to subsequent policy
    /// checks immediately and is forwarded to every existing browser instance (pushed to the
    /// sidecar via `set_policy` before its next request) as well as new instances.
    pub fn set_policy_config(&self, policy: BrowserPolicyConfig) {
        *self
            .policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = policy.clone();
        for inst in self.all_instances() {
            inst.manager.set_policy_config(policy.clone());
        }
    }

    /// Whether newly started browser instances run headless (already-running instances keep
    /// the mode they were started with).
    pub fn headless(&self) -> bool {
        self.headless.load(Ordering::SeqCst)
    }

    /// Update the headless mode used by browser instances started from now on.
    pub fn set_headless(&self, headless: bool) {
        self.headless.store(headless, Ordering::SeqCst);
    }

    /// Current idle timeout in milliseconds (`0` disables idle sweeping).
    pub fn idle_timeout_ms(&self) -> u64 {
        self.idle_timeout_ms.load(Ordering::SeqCst)
    }

    /// Update the idle timeout read by the sweeper on every check.
    pub fn set_idle_timeout_ms(&self, idle_timeout_ms: u64) {
        self.idle_timeout_ms.store(idle_timeout_ms, Ordering::SeqCst);
    }

    pub fn base_config(&self) -> &BrowserManagerConfig {
        &self.base_config
    }

    pub fn screenshots_root(&self) -> &Path {
        &self.screenshots_root
    }

    pub fn profiles_root(&self) -> &Path {
        &self.profiles_root
    }

    pub fn is_available(&self) -> bool {
        self.base_config.is_available()
    }

    pub fn len(&self) -> usize {
        self.instances.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn max_instances(&self) -> usize {
        self.max_instances
    }

    /// Checked get-or-create that enforces `max_instances` for new pool keys. Existing keys
    /// are always returned unblocked. When at capacity it runs `sweep_idle` first, then refuses
    /// with `"max browser instances reached, close idle instances first"` if still full.
    pub async fn get_or_create_checked(
        &self,
        session_id: Option<&str>,
        browser_session: Option<&str>,
    ) -> Result<Arc<BrowserInstance>, String> {
        self.get_or_create_checked_with_project(session_id, browser_session, None).await
    }

    /// [`BrowserPool::get_or_create_checked`] carrying an owning `project_id` so traffic the
    /// instance captures is attributed to that project.
    pub async fn get_or_create_checked_with_project(
        &self,
        session_id: Option<&str>,
        browser_session: Option<&str>,
        project_id: Option<&str>,
    ) -> Result<Arc<BrowserInstance>, String> {
        if let Some(existing) = self.find(session_id, browser_session) {
            self.adopt_project(&existing, project_id);
            existing.manager.touch_last_used();
            return Ok(existing);
        }
        let _guard = self.create_lock.lock().await;
        if let Some(existing) = self.find(session_id, browser_session) {
            self.adopt_project(&existing, project_id);
            existing.manager.touch_last_used();
            return Ok(existing);
        }
        if self.max_instances > 0 && self.len() >= self.max_instances {
            self.sweep_idle(self.idle_timeout_ms()).await;
            if self.len() >= self.max_instances {
                return Err("max browser instances reached, close idle instances first".to_string());
            }
        }
        Ok(self.get_or_create_with_project(session_id, browser_session, project_id))
    }

    /// Look up (or lazily create the shell of) an instance for `(session_id, browser_session)`.
    /// Never spawns sidecar/Chrome by itself.
    pub fn get_or_create(
        &self,
        session_id: Option<&str>,
        browser_session: Option<&str>,
    ) -> Arc<BrowserInstance> {
        self.get_or_create_with_project(session_id, browser_session, None)
    }

    /// [`BrowserPool::get_or_create`] carrying an owning `project_id`.
    pub fn get_or_create_with_project(
        &self,
        session_id: Option<&str>,
        browser_session: Option<&str>,
        project_id: Option<&str>,
    ) -> Arc<BrowserInstance> {
        let key = pool_key(session_id, browser_session);
        let mut map = self.instances.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(inst) = map.get(&key) {
            self.adopt_project(inst, project_id);
            inst.manager.touch_last_used();
            return Arc::clone(inst);
        }
        let dir_name = safe_key_dirname(&key);
        let mut cfg = self.base_config.clone();
        // New instances pick up the live headless mode / URL policy / idle timeout.
        cfg.headless = self.headless();
        cfg.policy = self.policy_config();
        cfg.pool_idle_timeout_ms = self.idle_timeout_ms();
        cfg.screenshot_dir = self.screenshots_root.join(&dir_name);
        cfg.user_data_dir = if cfg.cdp_url.is_some() {
            None
        } else {
            Some(self.profiles_root.join(&dir_name))
        };
        cfg.profiles_root = Some(self.profiles_root.clone());
        cfg.instance_key = Some(key.clone());
        cfg.session_id = session_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        cfg.project_id = project_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

        let manager = Arc::new(BrowserManager::with_traffic_store(cfg, Arc::clone(&self.traffic)));
        let inst = Arc::new(BrowserInstance {
            key: key.clone(),
            session_id: cfg_session_id(&manager),
            project_id: cfg_project_id(&manager),
            browser_session: browser_session
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            manager,
        });
        map.insert(key, Arc::clone(&inst));
        inst
    }

    /// Re-tag a pooled instance with `project_id` only while it is still unattributed. An
    /// existing owner project is never overwritten (traffic attribution / `stop_project` stay
    /// stable even if another caller passes a different project id).
    fn adopt_project(&self, inst: &Arc<BrowserInstance>, project_id: Option<&str>) {
        let Some(project) = project_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        if inst.manager.project_id().is_some() {
            return;
        }
        inst.manager.set_project_id(project);
    }

    fn lookup_by_tuple(&self, session_id: Option<&str>, browser_session: Option<&str>) -> Option<Arc<BrowserInstance>> {
        let key = pool_key(session_id, browser_session);
        self.instances
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .cloned()
    }

    pub fn find(&self, session_id: Option<&str>, browser_session: Option<&str>) -> Option<Arc<BrowserInstance>> {
        self.lookup_by_tuple(session_id, browser_session)
    }

    pub fn find_by_key(&self, key: &str) -> Option<Arc<BrowserInstance>> {
        self.instances.lock().unwrap_or_else(|p| p.into_inner()).get(key).cloned()
    }

    pub fn remove_by_key(&self, key: &str) -> Option<Arc<BrowserInstance>> {
        self.instances.lock().unwrap_or_else(|p| p.into_inner()).remove(key)
    }

    fn remove_arc(&self, inst: &Arc<BrowserInstance>) -> bool {
        let mut map = self.instances.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(current) = map.get(&inst.key) {
            if Arc::ptr_eq(current, inst) {
                map.remove(&inst.key);
                return true;
            }
        }
        false
    }

    /// All pooled instances, most recently used first.
    pub fn all_instances(&self) -> Vec<Arc<BrowserInstance>> {
        let mut list: Vec<Arc<BrowserInstance>> = self
            .instances
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.manager
                .last_used_ms()
                .cmp(&a.manager.last_used_ms())
                .then_with(|| a.key.cmp(&b.key))
        });
        list
    }

    pub fn most_recent_instance(&self) -> Option<Arc<BrowserInstance>> {
        self.all_instances().into_iter().next()
    }

    pub fn all_screenshot_dirs(&self) -> Vec<PathBuf> {
        self.all_instances()
            .into_iter()
            .map(|inst| inst.manager.screenshot_dir().to_path_buf())
            .collect()
    }

    pub async fn select_instance_for_replay(
        &self,
        session_id: Option<&str>,
        browser_session: Option<&str>,
    ) -> Result<Arc<BrowserInstance>, String> {
        let has_sel = session_id.is_some_and(|s| !s.trim().is_empty())
            || browser_session.is_some_and(|s| !s.trim().is_empty());
        if !has_sel {
            // Never borrow another session's browser via `most_recent_instance()`: replay without
            // an explicit selection uses its own unattributed default slot instead.
            return self.get_or_create_checked(None, None).await;
        }
        self.get_or_create_checked(session_id, browser_session).await
    }

    /// Dedicated sidecar owner used for `via: "browser"` traffic replay so replay runs in its
    /// own tab/target instead of the global focus tab used by other agents.
    pub fn replay_owner_for_caller(caller_id: Option<&str>) -> String {
        let caller = caller_id.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("default");
        format!("{caller}:replay")
    }

    /// Caller-scoped replay instance selection: the requested `session_id` must match the
    /// caller's own `caller_session_id` (when one is known); cross-session selection is rejected
    /// so `via: "browser"` cannot borrow another session's Chrome/login state.
    pub async fn select_instance_for_replay_for_caller(
        &self,
        caller_session_id: Option<&str>,
        session_id: Option<&str>,
        browser_session: Option<&str>,
    ) -> Result<Arc<BrowserInstance>, String> {
        let caller = caller_session_id.map(str::trim).filter(|s| !s.is_empty());
        let requested = session_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(req) = requested {
            match caller {
                Some(c) if c == req => {}
                Some(_) => {
                    return Err(
                        "traffic replay cannot select another session's browser instance".to_string(),
                    );
                }
                None => {
                    return Err(
                        "traffic replay with an explicit session_id requires a caller session"
                            .to_string(),
                    );
                }
            }
        }
        self.get_or_create_checked(caller, browser_session).await
    }

    /// Stop and remove every pooled instance owned by `session_id` (its default instance and any
    /// named `browser_session` handles: keys `<session_id>` / `<session_id>:<handle>`). Profile
    /// data on disk is kept. Returns the number of stopped instances.
    ///
    /// Call this when a chat session is deleted so its Chrome processes do not linger until the
    /// idle sweeper (or process exit). The HTTP session-delete handler lives in `web/api.rs`.
    pub async fn stop_session(&self, session_id: &str) -> usize {
        let sid = session_id.trim();
        if sid.is_empty() {
            return 0;
        }
        // Match the recorded session id exactly (never by key prefix): keys are escaped and
        // another session whose id merely starts with `sid + ":"` must not be stopped.
        let targets: Vec<Arc<BrowserInstance>> = self
            .instances
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|inst| inst.session_id.as_deref() == Some(sid))
            .cloned()
            .collect();
        self.stop_instances(targets).await
    }

    /// Stop and remove every pooled instance tagged with `project_id`. Returns the count.
    pub async fn stop_project(&self, project_id: &str) -> usize {
        let pid = project_id.trim();
        if pid.is_empty() {
            return 0;
        }
        let targets: Vec<Arc<BrowserInstance>> = self
            .all_instances()
            .into_iter()
            .filter(|inst| inst.manager.project_id().as_deref() == Some(pid))
            .collect();
        self.stop_instances(targets).await
    }

    async fn stop_instances(&self, targets: Vec<Arc<BrowserInstance>>) -> usize {
        let mut stopped = 0usize;
        for inst in targets {
            // Reject new requests on this instance, remove it from the map first so concurrent
            // lookups create a fresh instance instead of racing the shutdown of this one.
            inst.manager.mark_stopping();
            if self.remove_arc(&inst) {
                inst.manager.stop().await;
                stopped += 1;
            }
        }
        stopped
    }

    /// Evict instances idle for at least `idle_timeout_ms` that are not in human takeover mode
    /// and have no in-flight request. Stops sidecar + Chrome and removes the instance shell from
    /// the pool (profile stays on disk for reuse on the next start). Removal happens **before**
    /// stopping so a concurrent lookup never sees a half-stopped instance that could restart
    /// Chrome and then be evicted as an orphan. `idle_timeout_ms == 0` disables sweeping.
    pub async fn sweep_idle(&self, idle_timeout_ms: u64) -> usize {
        if idle_timeout_ms == 0 {
            return 0;
        }
        let candidates: Vec<Arc<BrowserInstance>> = self
            .all_instances()
            .into_iter()
            .filter(|inst| {
                inst.idle_ms() >= idle_timeout_ms
                    && inst.manager.control_mode() != "human"
                    && !inst.manager.is_stopping()
                    && inst.manager.in_flight_count() == 0
            })
            .collect();
        let mut stopped = 0usize;
        for inst in candidates {
            if inst.manager.control_mode() == "human" {
                continue;
            }
            // Atomically set `stopping` only if still idle; in-flight requests are skipped.
            if !inst.manager.try_mark_stopping_if_idle() {
                continue;
            }
            if inst.manager.control_mode() == "human" {
                inst.manager.clear_stopping();
                continue;
            }
            if self.remove_arc(&inst) {
                // Removed from the map first; now stop the sidecar/Chrome.
                inst.manager.stop().await;
                stopped += 1;
            } else {
                // Another path already removed it; leave it marked stopping.
                inst.manager.clear_stopping();
            }
        }
        stopped
    }

    /// Spawn a background idle sweeper task on the current Tokio runtime. The task always
    /// starts (even when idle sweeping is currently disabled) and reads the current timeout on
    /// every tick, so changing `browser_idle_timeout_ms` takes effect without a restart.
    pub fn spawn_idle_sweeper(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let pool = Arc::clone(self);
        handle.spawn(async move {
            loop {
                tokio::time::sleep(IDLE_SWEEPER_TICK).await;
                let idle_timeout_ms = pool.idle_timeout_ms();
                if idle_timeout_ms == 0 {
                    continue;
                }
                pool.sweep_idle(idle_timeout_ms).await;
            }
        });
    }
}

fn cfg_session_id(manager: &BrowserManager) -> Option<String> {
    manager.config().session_id.clone()
}

fn cfg_project_id(manager: &BrowserManager) -> Option<String> {
    manager.config().project_id.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::fake::FakeSidecar;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use serde_json::json;

    fn pool_with_fake(tag: &str) -> (Arc<BrowserPool>, FakeSidecar, PathBuf) {
        let fake = FakeSidecar::new(tag);
        let dir = std::env::temp_dir().join(format!("oxsy-pool-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pool = Arc::new(BrowserPool::new(
            fake.config(),
            Arc::new(TrafficStore::new(TrafficConfig::default())),
            dir.join("profiles"),
            dir.join("shots"),
        ));
        (pool, fake, dir)
    }

    #[test]
    fn pool_key_escapes_separators_and_session_handle_charset() {
        assert_eq!(pool_key(Some("sess-A"), Some("tab2")), "sess-A:tab2");
        assert_eq!(pool_key(Some("sess-A"), None), "sess-A");
        assert_eq!(pool_key(None, None), "default");
        // Colon collision: `A` + `B:c` vs `A:B` + `c` must never share a pool key.
        let k1 = pool_key(Some("A"), Some("B:c"));
        let k2 = pool_key(Some("A:B"), Some("c"));
        assert_ne!(k1, k2, "{k1} vs {k2}");
        assert_eq!(k1, "A:B%3Ac");
        assert_eq!(k2, "A%3AB:c");
        // Percent is escaped too, so no collision with an escaped component.
        assert_ne!(pool_key(Some("A%3AB"), Some("c")), k2);
        // Default key (no ':') never equals a named key (always contains exactly one ':').
        assert!(!pool_key(Some("A:B%3Ac"), None).contains(':'));
        assert!(!is_valid_browser_session_handle("A:B"));
        assert!(!is_valid_browser_session_handle(""));
        assert!(!is_valid_browser_session_handle(&"a".repeat(129)));
        assert!(is_valid_browser_session_handle("tab2"));
        assert!(is_valid_browser_session_handle("a_b.c-1"));
    }

    #[test]
    fn vuln_store_is_shared_and_in_memory_for_new_pool() {
        let dir = std::env::temp_dir().join(format!("oxsy-pool-vulns-{}", uuid::Uuid::new_v4()));
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = BrowserPool::new(
            BrowserManagerConfig::default(),
            traffic,
            dir.join("profiles"),
            dir.join("shots"),
        );
        let a = pool.vuln_store();
        let b = pool.vuln_store();
        assert!(Arc::ptr_eq(&a, &b), "pool returns the same shared VulnStore");
        assert!(a.is_empty());
        assert!(a.persist_path().is_none(), "BrowserPool::new is in-memory (tests)");
    }

    #[tokio::test]
    async fn adopt_project_does_not_overwrite_existing_owner() {
        let (pool, _fake, dir) = pool_with_fake("adopt");
        let inst = pool.get_or_create_with_project(Some("s1"), None, Some("p1"));
        assert_eq!(inst.manager.project_id().as_deref(), Some("p1"));
        let again = pool.get_or_create_with_project(Some("s1"), None, Some("p2"));
        assert!(Arc::ptr_eq(&inst, &again));
        assert_eq!(
            inst.manager.project_id().as_deref(),
            Some("p1"),
            "existing attribution must not be overwritten"
        );
        // Unattributed shell adopts the first explicit project.
        let inst2 = pool.get_or_create_with_project(Some("s2"), None, None);
        assert_eq!(inst2.manager.project_id(), None);
        pool.get_or_create_with_project(Some("s2"), None, Some("p9"));
        assert_eq!(inst2.manager.project_id().as_deref(), Some("p9"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_session_matches_exact_session_id_not_prefix() {
        let (pool, _fake, dir) = pool_with_fake("stop-session");
        let a = pool.get_or_create(Some("A"), None);
        let a_b = pool.get_or_create(Some("A:B"), Some("c"));
        let a_handle = pool.get_or_create(Some("A"), Some("B:c"));
        assert_eq!(pool.len(), 3);
        assert_ne!(a.key, a_handle.key, "colliding-looking tuples are distinct");
        let stopped = pool.stop_session("A").await;
        assert_eq!(stopped, 2, "stops A default + A's escaped handle instance only");
        assert!(pool.find(Some("A"), None).is_none());
        assert!(pool.find(Some("A"), Some("B:c")).is_none());
        assert!(pool.find(Some("A:B"), Some("c")).is_some(), "session A:B must not be stopped");
        assert!(Arc::ptr_eq(&pool.find(Some("A:B"), Some("c")).unwrap(), &a_b));
        assert!(!Arc::ptr_eq(&a, &a_b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sweep_idle_skips_in_flight_and_updates_last_used_on_completion() {
        let (pool, _fake, dir) = pool_with_fake("sweep-inflight");
        let inst = pool.get_or_create(Some("busy"), None);
        inst.manager.request("state", json!({}), None).await.unwrap();
        let before = inst.manager.last_used_ms();

        // Start a long action (fake sidecar sleeps ~1s for wait).
        let mgr = inst.manager.clone();
        let handle = tokio::spawn(async move {
            mgr.request("act", json!({"action": "wait", "seconds": 1.0}), None).await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while inst.manager.in_flight_count() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(inst.manager.in_flight_count(), 1);
        tokio::time::sleep(Duration::from_millis(5)).await;
        let swept = pool.sweep_idle(1).await;
        assert_eq!(swept, 0, "in-flight instance must not be swept as idle");
        assert!(pool.find(Some("busy"), None).is_some(), "instance stays in pool");

        let res = handle.await.unwrap().unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(inst.manager.in_flight_count(), 0);
        assert!(
            inst.manager.last_used_ms() > before,
            "last_used refreshed when request completes (before={before}, after={})",
            inst.manager.last_used_ms()
        );

        // After completion and an idle interval the instance is swept, removed before stop.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let swept = pool.sweep_idle(5).await;
        assert_eq!(swept, 1);
        assert!(pool.find(Some("busy"), None).is_none(), "removed from pool");
        assert!(inst.manager.is_stopping(), "evicted instance rejects new requests");
        assert!(!inst.manager.is_running());
        let err = inst.manager.request("state", json!({}), None).await.unwrap_err();
        assert!(err.to_string().contains("stopping"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn replay_selection_is_scoped_to_caller_and_never_borrows_most_recent() {
        let (pool, _fake, dir) = pool_with_fake("replay-select");
        let other = pool.get_or_create(Some("other-session"), None);
        // No selector: dedicated default slot, NOT the most recent other-session instance.
        let default_inst = pool.select_instance_for_replay(None, None).await.unwrap();
        assert!(!Arc::ptr_eq(&default_inst, &other));
        assert_eq!(default_inst.session_id, None);

        // Caller-scoped selection rejects another session's browser.
        let err = pool
            .select_instance_for_replay_for_caller(Some("my-session"), Some("other-session"), None)
            .await
            .unwrap_err();
        assert!(err.contains("another session"), "{err}");
        let mine = pool
            .select_instance_for_replay_for_caller(Some("my-session"), Some("my-session"), None)
            .await
            .unwrap();
        assert_eq!(mine.session_id.as_deref(), Some("my-session"));
        assert_eq!(BrowserPool::replay_owner_for_caller(Some("sub-1")), "sub-1:replay");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hot_settings_update_policy_headless_and_idle_sweeper_without_restart() {
        let (pool, _fake, dir) = pool_with_fake("hot-settings");
        assert!(!pool.policy_config().block_private);
        assert!(pool.headless());
        assert_eq!(pool.idle_timeout_ms(), crate::config::DEFAULT_BROWSER_IDLE_TIMEOUT_MS);

        // Existing instance keeps its started headless mode but receives the live policy.
        let existing = pool.get_or_create(Some("hot-existing"), None);
        assert!(existing.manager.config().headless);
        assert!(!existing.manager.policy_config().block_private);

        pool.set_headless(false);
        pool.set_policy_config(BrowserPolicyConfig {
            block_private: true,
            ..pool.policy_config()
        });
        pool.set_idle_timeout_ms(50);
        assert!(!pool.headless());
        assert!(pool.policy_config().block_private);
        assert_eq!(pool.idle_timeout_ms(), 50);
        assert!(
            existing.manager.config().headless,
            "already started instance keeps its headless mode"
        );
        assert!(
            existing.manager.policy_config().block_private,
            "existing instance receives the new URL/SSRF policy"
        );

        // New instance picks up the new headless mode and policy.
        let fresh = pool.get_or_create(Some("hot-fresh"), None);
        assert!(!fresh.manager.config().headless);
        assert!(fresh.manager.policy_config().block_private);

        // The sweeper reads the current timeout on every tick: it was spawned while sweeping was
        // enabled and an instance created before the timeout change is evicted without restart.
        pool.spawn_idle_sweeper();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if pool.find(Some("hot-existing"), None).is_none()
                && pool.find(Some("hot-fresh"), None).is_none()
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "idle sweeper did not apply the updated timeout: len={}",
                pool.len()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
