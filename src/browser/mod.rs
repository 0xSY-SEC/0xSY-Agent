//! Native browser sidecar integration (P2): JSON Lines stdio client and session manager.
//!
//! - [`client::SidecarClient`] speaks the line-delimited JSON protocol over child stdio.
//! - [`BrowserManager`] owns the sidecar lifecycle, `start` parameters, cached status and
//!   per-call timeouts, and routes `traffic` notifications into a shared [`TrafficStore`].
//!
//! `browser` tool sidecar protocol is implemented in Python by `browser/oxsy_browser`.

pub mod client;
pub mod manager;
pub mod policy;
pub mod pool;

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

pub use manager::{BrowserManager, BrowserManagerConfig, binary_exists};
pub use policy::{
    BrowserPolicyConfig, canonicalize_url, check_url_policy, check_url_policy_async,
    parse_url_parts, resolve_url_for_connect_async, resolve_url_policy_async,
    validate_and_normalize_url_async,
};
pub use pool::{BrowserInstance, BrowserPool, pool_key};

/// Whether a bare executable name exists in one of the directories on `PATH`.
#[cfg(test)]
pub(crate) fn binary_on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

use crate::tools::ToolRegistry;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};

/// Status JSON returned by `GET /api/browser/status` (and `BrowserManager::status()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserStatus {
    pub available: bool,
    pub running: bool,
    pub url: Option<String>,
    pub title: Option<String>,
    pub cdp_url: Option<String>,
    pub error: Option<String>,
}

/// Errors produced by the sidecar client / manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserError {
    /// Sidecar disabled or not installed (python binary missing); message carries setup hints.
    Unavailable(String),
    /// Spawn failure, stdin/stdout I/O failure, child exit / crash.
    Transport(String),
    /// Malformed protocol message.
    Protocol(String),
    /// Sidecar returned `{"error":{"message":"..."}}` (e.g. element index not found, timeout).
    Rpc(String),
    /// No response arrived within the per-call timeout.
    Timeout { method: String, timeout_ms: u64 },
}

impl std::fmt::Display for BrowserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BrowserError::Unavailable(msg)
            | BrowserError::Transport(msg)
            | BrowserError::Protocol(msg)
            | BrowserError::Rpc(msg) => f.write_str(msg),
            BrowserError::Timeout { method, timeout_ms } => {
                write!(f, "browser sidecar request `{method}` timed out after {timeout_ms} ms")
            }
        }
    }
}

impl std::error::Error for BrowserError {}

/// Resolve the `browser/` project directory:
/// 1. explicit `browser_dir` override (`OXSY_BROWSER_DIR` / settings `browser_dir` or `browser.dir`);
/// 2. `<cwd>/browser` if it exists;
/// 3. in web mode (`static_dir` provided), walk ancestors of `static_dir` (and `<cwd>/web/out`)
///    to find the directory named `web`, then use its parent's `browser/` if that exists
///    (`<repo>/browser` for `<repo>/web/out`);
/// 4. Fallback: `<cwd>/browser` (whether or not it exists yet).
pub fn resolve_browser_dir(
    override_dir: Option<&Path>,
    cwd: &Path,
    static_dir: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = override_dir.filter(|d| !d.as_os_str().is_empty()) {
        if dir.is_absolute() {
            return dir.to_path_buf();
        }
        return cwd.join(dir);
    }
    let cwd_browser = cwd.join("browser");
    if cwd_browser.is_dir() {
        return cwd_browser;
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(sd) = static_dir.filter(|p| !p.as_os_str().is_empty()) {
        roots.push(sd.to_path_buf());
    }
    // Also probe `<cwd>/web/out` (default static dir) when static_dir was custom/absent.
    let default_web_out = cwd.join("web").join("out");
    if !roots.iter().any(|r| r == &default_web_out) {
        roots.push(default_web_out);
    }
    for root in &roots {
        for ancestor in root.ancestors() {
            if ancestor.file_name().and_then(|n| n.to_str()) == Some("web")
                && let Some(repo_root) = ancestor.parent()
            {
                let candidate = repo_root.join("browser");
                if candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    cwd_browser
}

/// Resolve the sidecar Python interpreter: override (`OXSY_BROWSER_PYTHON`) first, then
/// `<browser_dir>/.venv/bin/python` (or `.venv/Scripts/python.exe` on Windows if present).
pub fn resolve_python_bin(override_bin: Option<&Path>, browser_dir: &Path) -> PathBuf {
    if let Some(py) = override_bin.filter(|p| !p.as_os_str().is_empty()) {
        // Bare command names like `python3` are resolved via PATH at spawn/check time.
        if py.is_absolute() || py.components().count() == 1 {
            return py.to_path_buf();
        }
        return browser_dir.join(py);
    }
    let unix_default = browser_dir.join(".venv").join("bin").join("python");
    #[cfg(windows)]
    {
        let win_default = browser_dir.join(".venv").join("Scripts").join("python.exe");
        if !unix_default.is_file() && win_default.is_file() {
            return win_default;
        }
    }
    unix_default
}

// ---------------------------------------------------------------------------
// Tool -> BrowserPool / TrafficStore binding registry
//
// `builtin_tools()` constructs stateless `BrowserTool::new()` / `traffic_*` tools before
// `WebState` exists. `WebState` binds its `tools: Arc<ToolRegistry>` (and `tool_output_dir`)
// to its `BrowserPool` (whose `traffic_store()` is `WebState.traffic`). Tool calls resolve
// the pool from `ToolContext.tools` (exact registry) or `ToolContext.tool_output_dir`
// (subagents with filtered registries inherit `tool_output_dir`), then pick an instance
// by `ToolContext.session_id` + optional `browser_session` tool parameter. CLI/non-web runs
// fall back to a shared per-`tool_output_dir` pool.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct BindingTable {
    by_tools: Vec<(Weak<ToolRegistry>, Weak<BrowserPool>)>,
    by_output_dir: HashMap<PathBuf, Weak<BrowserPool>>,
    default_by_output_dir: HashMap<PathBuf, Weak<BrowserPool>>,
}

static BINDINGS: OnceLock<StdMutex<BindingTable>> = OnceLock::new();

fn bindings() -> &'static StdMutex<BindingTable> {
    BINDINGS.get_or_init(|| StdMutex::new(BindingTable::default()))
}

fn prune(table: &mut BindingTable) {
    table.by_tools.retain(|(t, p)| t.strong_count() > 0 && p.strong_count() > 0);
    table.by_output_dir.retain(|_, p| p.strong_count() > 0);
    table.default_by_output_dir.retain(|_, p| p.strong_count() > 0);
}

fn output_dir_for_pool(pool: &BrowserPool) -> PathBuf {
    pool.screenshots_root()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| pool.screenshots_root().to_path_buf())
}

/// Bind a shared `ToolRegistry` (and its output directory) to a `BrowserPool`.
pub fn bind_pool_to_tools(tools: &Arc<ToolRegistry>, pool: &Arc<BrowserPool>) {
    let mut guard = bindings().lock().unwrap_or_else(|p| p.into_inner());
    prune(&mut guard);
    let tools_weak = Arc::downgrade(tools);
    guard.by_tools.retain(|(existing, _)| existing.as_ptr() != tools_weak.as_ptr());
    guard.by_tools.push((tools_weak, Arc::downgrade(pool)));
    guard.by_output_dir.insert(output_dir_for_pool(pool), Arc::downgrade(pool));
}

/// Resolve the `BrowserPool` a `browser` / `traffic_*` tool call should use.
pub fn resolve_pool_for_tool(
    explicit: Option<&Arc<BrowserPool>>,
    tools: Option<&Arc<ToolRegistry>>,
    cwd: &Path,
    tool_output_dir: &Path,
) -> Arc<BrowserPool> {
    if let Some(p) = explicit {
        return Arc::clone(p);
    }
    {
        let mut guard = bindings().lock().unwrap_or_else(|p| p.into_inner());
        prune(&mut guard);
        if let Some(tools) = tools {
            for (t, p) in &guard.by_tools {
                if let (Some(live_tools), Some(live_pool)) = (t.upgrade(), p.upgrade())
                    && Arc::ptr_eq(&live_tools, tools)
                {
                    return live_pool;
                }
            }
        }
        if let Some(p) = guard.by_output_dir.get(tool_output_dir).and_then(Weak::upgrade) {
            return p;
        }
    }
    // Fallback: create (or reuse) a shared pool for this tool_output_dir (CLI / standalone).
    let mut guard = bindings().lock().unwrap_or_else(|p| p.into_inner());
    prune(&mut guard);
    if let Some(p) = guard.default_by_output_dir.get(tool_output_dir).and_then(Weak::upgrade) {
        return p;
    }
    let mut config = crate::config::Config::load(cwd).unwrap_or_else(|err| {
        tracing::warn!(%err, "failed to load config for browser pool defaults; using defaults");
        crate::config::Config { cwd: cwd.to_path_buf(), ..crate::config::Config::default() }
    });
    config.cwd = cwd.to_path_buf();
    let mut base = BrowserManagerConfig::from_config(&config, None);
    base.screenshot_dir = tool_output_dir.join("browser");
    // In-memory traffic store for ad-hoc pools (avoid writing real home in ad-hoc tool tests).
    let traffic = Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::from_config(&config)));
    let home = crate::config::oxsy_home_dir().unwrap_or_else(|| std::env::temp_dir().join("oxsy-home"));
    let profiles_root = home.join("browser").join("profiles");
    let shot_root = base.screenshot_dir.clone();
    let pool = Arc::new(BrowserPool::new(base, traffic, profiles_root, shot_root));
    guard.default_by_output_dir.insert(tool_output_dir.to_path_buf(), Arc::downgrade(&pool));
    pool
}
