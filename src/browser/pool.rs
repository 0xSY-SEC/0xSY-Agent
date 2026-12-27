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
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

/// Compute the pool key from `session_id` and optional explicit `browser_session` handle.
pub fn pool_key(session_id: Option<&str>, browser_session: Option<&str>) -> String {
    let sid = session_id.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("default");
    match browser_session.map(str::trim).filter(|s| !s.is_empty()) {
        Some(bs) => format!("{sid}:{bs}"),
        None => sid.to_string(),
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
    policy: BrowserPolicyConfig,
    traffic: Arc<TrafficStore>,
    vulns: Arc<VulnStore>,
    profiles_root: PathBuf,
    screenshots_root: PathBuf,
    max_instances: usize,
    idle_timeout_ms: u64,
    create_lock: tokio::sync::Mutex<()>,
    sitemap_config: crate::sitemap::SitemapConfig,
    sitemap_store: std::sync::OnceLock<Arc<crate::sitemap::SiteMapStore>>,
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
        Self {
            instances: StdMutex::new(HashMap::new()),
            base_config,
            policy,
            traffic,
            vulns: Arc::new(VulnStore::new(None)),
            profiles_root,
            screenshots_root,
            max_instances,
            idle_timeout_ms,
            create_lock: tokio::sync::Mutex::new(()),
            sitemap_config: crate::sitemap::SitemapConfig::default(),
            sitemap_store: std::sync::OnceLock::new(),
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

    pub fn sitemap_config(&self) -> &crate::sitemap::SitemapConfig {
        &self.sitemap_config
    }

    pub fn policy_config(&self) -> BrowserPolicyConfig {
        self.policy.clone()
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
            self.sweep_idle(self.idle_timeout_ms).await;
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
        cfg.screenshot_dir = self.screenshots_root.join(&dir_name);
        cfg.user_data_dir = if cfg.cdp_url.is_some() {
            None
        } else {
            Some(self.profiles_root.join(&dir_name))
        };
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

    /// Re-tag a pooled instance with `project_id` when it is still unattributed (or being
    /// adopted by an explicit project). The pool key stays `(session_id, browser_session)` so
    /// browser isolation is unchanged.
    fn adopt_project(&self, inst: &Arc<BrowserInstance>, project_id: Option<&str>) {
        let Some(project) = project_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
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
            if let Some(inst) = self.most_recent_instance() {
                inst.touch();
                return Ok(inst);
            }
        }
        self.get_or_create_checked(session_id, browser_session).await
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
        let prefix = format!("{sid}:");
        let targets: Vec<Arc<BrowserInstance>> = self
            .instances
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|inst| {
                inst.session_id.as_deref() == Some(sid)
                    || inst.key == sid
                    || inst.key.starts_with(&prefix)
            })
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
            // Remove from the map first so concurrent lookups create a fresh instance instead of
            // racing the shutdown of this one.
            if self.remove_arc(&inst) {
                inst.manager.stop().await;
                stopped += 1;
            }
        }
        stopped
    }

    /// Evict instances idle for at least `idle_timeout_ms` that are not in human takeover mode.
    /// Stops sidecar + Chrome and removes the instance shell from the pool (profile stays on
    /// disk for reuse on the next start). `idle_timeout_ms == 0` disables sweeping.
    pub async fn sweep_idle(&self, idle_timeout_ms: u64) -> usize {
        if idle_timeout_ms == 0 {
            return 0;
        }
        let candidates: Vec<Arc<BrowserInstance>> = self
            .all_instances()
            .into_iter()
            .filter(|inst| inst.idle_ms() >= idle_timeout_ms && inst.manager.control_mode() != "human")
            .collect();
        let mut stopped = 0usize;
        for inst in candidates {
            if inst.manager.control_mode() == "human" {
                continue;
            }
            inst.manager.stop().await;
            if self.remove_arc(&inst) {
                stopped += 1;
            }
        }
        stopped
    }

    /// Spawn a background idle sweeper task on the current Tokio runtime (no-op when disabled).
    pub fn spawn_idle_sweeper(self: &Arc<Self>, idle_timeout_ms: u64) {
        if idle_timeout_ms == 0 {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let pool = Arc::clone(self);
        let interval_ms = (idle_timeout_ms / 4).clamp(1_000, 20_000);
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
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
    use crate::traffic::{TrafficConfig, TrafficStore};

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
}
