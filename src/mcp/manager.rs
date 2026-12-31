//! MCP connection manager (design doc §6.3, §6.7, §14.5).
//!
//! [`McpManager::connect_all`] connects every non-disabled configured server **concurrently**
//! (stdio and Streamable HTTP), fetches its tool and prompt lists and wraps each tool as an
//! [`McpTool`] (`mcp__<server>__<tool>`). Failed servers are recorded together with their
//! error and never abort the session; disabled servers are reported as `"disabled"`.
//!
//! Runtime state (status, error, latency, tools, prompts, client) is guarded by locks so
//! [`McpManager::reconnect_server`], [`McpManager::set_server_enabled`],
//! [`McpManager::server_statuses`] (non-blocking cached status) and
//! [`McpManager::refresh_once`] can be called while sessions are running. Tool updates are
//! pushed into a [`ToolRegistry`] via [`ToolRegistry::replace_mcp_server_tools`].
//!
//! [`register_mcp_tools`] installs the manager's tools into a [`ToolRegistry`], adding
//! `tool_search` when any registered tool is deferred and the `list_mcp_resources` /
//! `read_mcp_resource` tools when at least one server is connected.

use crate::config::Config;
use crate::mcp::client::{
    DEFAULT_REQUEST_TIMEOUT_MS, McpClient, McpError, McpReadResourceResult, McpResource, PromptDef,
};
use crate::mcp::config::McpServerConfig;
use crate::mcp::http_client::format_server_target;
use crate::mcp::tool::{McpTool, mcp_tool_name};
use crate::prompts::SystemPrompt;
use crate::tools::contract::Tool;
use crate::tools::mcp_resources::{LIST_MCP_RESOURCES_TOOL, ListMcpResourcesTool, ReadMcpResourceTool};
use crate::tools::registry::ToolRegistry;
use crate::tools::tool_search::{TOOL_SEARCH_NAME, ToolSearchTool};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::RwLock as AsyncRwLock;

/// Minimum interval between automatic reconnect attempts for one failing server.
const RECONNECT_COOLDOWN: Duration = Duration::from_secs(30);
/// Minimum spacing between pure health probes inside `refresh_once` (callers poll more often
/// for `list_changed` via `server_statuses`, which is never throttled by this).
const MIN_HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// Consecutive failed probes on a connected server before attempting reconnect.
const MAX_CONSECUTIVE_FAILURES: u32 = 3;

/// Connection state of one configured MCP server (legacy summary API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpServerState {
    /// Connection still in flight.
    Pending,
    /// Handshake succeeded and the tool list was fetched.
    Connected,
    /// Connection failed (spawn error, timeout, protocol error, invalid config, ...).
    Failed(String),
    /// Explicitly disabled by configuration or `set_server_enabled`.
    Disabled,
}

impl McpServerState {
    /// Short label: `pending` / `connected` / `failed` / `disabled`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Connected => "connected",
            Self::Failed(_) => "failed",
            Self::Disabled => "disabled",
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }

    /// Error message when the connection failed.
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::Failed(message) => Some(message),
            _ => None,
        }
    }

    fn from_status(status: &str, last_error: Option<&str>) -> Self {
        match status {
            "connected" => Self::Connected,
            "connecting" => Self::Pending,
            "disabled" => Self::Disabled,
            other => Self::Failed(last_error.unwrap_or(other).to_string()),
        }
    }
}

/// Model-facing summary of one MCP tool for status payloads (`mcp__<server>__<tool>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    pub description: String,
}

/// Cached runtime status of one configured MCP server (serialized directly as `<ServerJson>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerStatusInfo {
    pub name: String,
    pub transport: String,
    pub target: String,
    pub enabled: bool,
    pub status: String,
    pub error: Option<String>,
    pub latency_ms: Option<u64>,
    pub tools_count: usize,
    pub tools: Vec<McpToolInfo>,
    pub prompts_count: usize,
    pub prompts: Vec<PromptDef>,
    pub has_resources: bool,
}

struct ServerEntry {
    name: String,
    config: McpServerConfig,
    enabled: bool,
    /// `"connected"` | `"connecting"` | `"failed"` | `"disabled"` | `"disconnected"`.
    status: String,
    last_error: Option<String>,
    latency_ms: Option<u64>,
    client: Option<Arc<McpClient>>,
    tools: Vec<Arc<dyn Tool>>,
    tool_infos: Vec<McpToolInfo>,
    instructions: Option<String>,
    has_resources: bool,
    consecutive_failures: u32,
    last_seen_tools_version: u64,
    last_seen_prompts_version: u64,
    last_health_probe: Option<Instant>,
    refreshing: Arc<AtomicBool>,
    reconnecting: Arc<AtomicBool>,
    last_reconnect_attempt: Option<Instant>,
}

impl ServerEntry {
    fn legacy_state(&self) -> McpServerState {
        McpServerState::from_status(&self.status, self.last_error.as_deref())
    }

    fn is_running(&self) -> bool {
        self.enabled && self.status == "connected"
    }

    fn status_info(&self, prompts: Vec<PromptDef>) -> McpServerStatusInfo {
        McpServerStatusInfo {
            name: self.name.clone(),
            transport: self.config.transport_label().to_string(),
            target: format_server_target(&self.config),
            enabled: self.enabled,
            status: self.status.clone(),
            error: self.last_error.clone(),
            latency_ms: self.latency_ms,
            tools_count: self.tools.len(),
            tools: self.tool_infos.clone(),
            prompts_count: prompts.len(),
            prompts,
            has_resources: self.has_resources,
        }
    }
}

/// Interior state shared with short-lived background refresh tasks (`Arc<ManagerCore>`).
struct ManagerCore {
    servers: RwLock<Vec<ServerEntry>>,
    prompts: AsyncRwLock<HashMap<String, Vec<PromptDef>>>,
    timeout_ms: u64,
    registry: Mutex<Option<Weak<ToolRegistry>>>,
    last_probe_started: Mutex<Option<Instant>>,
}

impl ManagerCore {
    fn read_servers(&self) -> std::sync::RwLockReadGuard<'_, Vec<ServerEntry>> {
        self.servers.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_servers(&self) -> std::sync::RwLockWriteGuard<'_, Vec<ServerEntry>> {
        self.servers.write().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn attached_registry(&self) -> Option<Arc<ToolRegistry>> {
        self.registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
    }

    fn tools_for_server(&self, name: &str) -> Vec<Arc<dyn Tool>> {
        self.read_servers()
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.tools.clone())
            .unwrap_or_default()
    }

    fn sync_server_tools(&self, name: &str, registry: Option<&ToolRegistry>) {
        let tools = self.tools_for_server(name);
        match registry {
            Some(registry) => {
                registry.replace_mcp_server_tools(name, tools);
                ensure_tool_search(registry);
            }
            None => {
                if let Some(attached) = self.attached_registry() {
                    attached.replace_mcp_server_tools(name, tools);
                    ensure_tool_search(&attached);
                }
            }
        }
    }

    /// Reconnect one server and update cached state. Returns `true` when connected, `false`
    /// when connection failed (entry `status` / `last_error` already updated). Does not touch
    /// `enabled`. Caller manages the `reconnecting` flag.
    async fn reconnect_inner(
        &self,
        name: &str,
        config: &McpServerConfig,
        manager_cwd: &std::path::Path,
    ) -> bool {
        let old_client = {
            let mut servers = self.write_servers();
            match servers.iter_mut().find(|entry| entry.name == name) {
                Some(entry) => {
                    if entry.enabled {
                        entry.status = "connecting".to_string();
                    }
                    entry.last_error = None;
                    entry.last_reconnect_attempt = Some(Instant::now());
                    entry.client.take()
                }
                None => return false,
            }
        };
        if let Some(old) = old_client {
            old.close().await;
        }

        match connect_data(name, config, self.timeout_ms, manager_cwd).await {
            Ok(data) => {
                {
                    let mut servers = self.write_servers();
                    if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                        entry.client = Some(data.client);
                        entry.tools = data.tools;
                        entry.tool_infos = data.tool_infos;
                        entry.instructions = data.instructions;
                        entry.has_resources = data.has_resources;
                        entry.latency_ms = Some(data.latency_ms);
                        entry.status = if entry.enabled { "connected".to_string() } else { "disabled".to_string() };
                        entry.last_error = None;
                        entry.consecutive_failures = 0;
                        entry.last_seen_tools_version = data.last_seen_tools_version;
                        entry.last_seen_prompts_version = data.last_seen_prompts_version;
                        entry.last_health_probe = Some(Instant::now());
                    }
                }
                self.prompts.write().await.insert(name.to_string(), data.prompts);
                true
            }
            Err(err) => {
                let message = err.to_string();
                let mut servers = self.write_servers();
                if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                    entry.client = None;
                    entry.tools.clear();
                    entry.tool_infos.clear();
                    entry.instructions = None;
                    entry.has_resources = false;
                    entry.latency_ms = None;
                    if entry.enabled {
                        entry.status = "failed".to_string();
                    }
                    entry.last_error = Some(message);
                }
                false
            }
        }
    }
}

/// One resource plus the server that exposes it.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerResource {
    pub server: String,
    pub resource: McpResource,
}

struct ConnectedData {
    client: Arc<McpClient>,
    tools: Vec<Arc<dyn Tool>>,
    tool_infos: Vec<McpToolInfo>,
    instructions: Option<String>,
    prompts: Vec<PromptDef>,
    has_resources: bool,
    last_seen_tools_version: u64,
    last_seen_prompts_version: u64,
    latency_ms: u64,
}

enum ConnectAttempt {
    Disabled,
    Done(Result<ConnectedData, McpError>),
}

fn fill_default_cwd(config: &mut McpServerConfig, manager_cwd: &std::path::Path) {
    if config.cwd.as_deref().map(str::trim).filter(|cwd| !cwd.is_empty()).is_none() {
        config.cwd = Some(manager_cwd.to_string_lossy().into_owned());
    }
}

async fn connect_data(
    name: &str,
    config: &McpServerConfig,
    timeout_ms: u64,
    manager_cwd: &std::path::Path,
) -> Result<ConnectedData, McpError> {
    let started = Instant::now();
    let mut effective = config.clone();
    fill_default_cwd(&mut effective, manager_cwd);
    let work = async {
        let client = Arc::new(McpClient::connect_config(&effective, timeout_ms).await?);
        let defs = client.list_tools().await?;
        let mut tools: Vec<Arc<dyn Tool>> = Vec::with_capacity(defs.len());
        let mut tool_infos = Vec::with_capacity(defs.len());
        for def in defs {
            let full_name = mcp_tool_name(name, &def.name);
            let tool = Arc::new(McpTool::new(Arc::clone(&client), name.to_string(), def));
            tool_infos.push(McpToolInfo { name: full_name, description: tool.description().to_string() });
            tools.push(tool as Arc<dyn Tool>);
        }
        let prompts = client.list_prompts().await.unwrap_or_default();
        let has_resources = client.capabilities().get("resources").is_some_and(|v| !v.is_null());
        let instructions = client
            .instructions()
            .map(str::trim)
            .filter(|instructions| !instructions.is_empty())
            .map(str::to_string);
        let last_seen_tools_version = client.tools_list_version_now();
        let last_seen_prompts_version = client.prompts_list_version_now();
        Ok(ConnectedData {
            client,
            tools,
            tool_infos,
            instructions,
            prompts,
            has_resources,
            last_seen_tools_version,
            last_seen_prompts_version,
            latency_ms: started.elapsed().as_millis() as u64,
        })
    };
    if timeout_ms == 0 {
        work.await
    } else {
        match tokio::time::timeout(Duration::from_millis(timeout_ms), work).await {
            Ok(result) => result,
            Err(_) => Err(McpError::Timeout { method: "connect".to_string(), timeout_ms }),
        }
    }
}

fn build_wrapped_tools(name: &str, client: &Arc<McpClient>, defs: Vec<crate::mcp::client::McpToolDef>) -> (Vec<Arc<dyn Tool>>, Vec<McpToolInfo>) {
    let mut tools: Vec<Arc<dyn Tool>> = Vec::with_capacity(defs.len());
    let mut tool_infos = Vec::with_capacity(defs.len());
    for def in defs {
        let full_name = mcp_tool_name(name, &def.name);
        let tool = Arc::new(McpTool::new(Arc::clone(client), name.to_string(), def));
        tool_infos.push(McpToolInfo { name: full_name, description: tool.description().to_string() });
        tools.push(tool as Arc<dyn Tool>);
    }
    (tools, tool_infos)
}

fn ensure_tool_search(registry: &ToolRegistry) {
    if registry.get(TOOL_SEARCH_NAME).is_none() && registry.has_deferred_tools() {
        registry.register_shared(Arc::new(ToolSearchTool::new()));
    }
}

/// Deduplicate MCP tools by model-facing name, keeping the first occurrence and warning on
/// collisions (e.g. server `a__b` tool `c` vs server `a` tool `b__c`).
fn dedup_tools_by_name(tools: impl Iterator<Item = Arc<dyn Tool>>) -> Vec<Arc<dyn Tool>> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for tool in tools {
        let name = tool.name().to_string();
        if seen.insert(name.clone()) {
            out.push(tool);
        } else {
            tracing::warn!(tool = %name, "duplicate MCP tool name across servers; keeping the first");
        }
    }
    out
}

/// Manages the MCP servers of one session (safe to share as `Arc<McpManager>`).
pub struct McpManager {
    core: Arc<ManagerCore>,
    cwd: RwLock<PathBuf>,
}

impl Default for McpManager {
    fn default() -> Self {
        Self::empty()
    }
}

impl McpManager {
    /// A manager with no servers.
    pub fn empty() -> Self {
        Self {
            core: Arc::new(ManagerCore {
                servers: RwLock::new(Vec::new()),
                prompts: AsyncRwLock::new(HashMap::new()),
                timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
                registry: Mutex::new(None),
                last_probe_started: Mutex::new(None),
            }),
            cwd: RwLock::new(std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
        }
    }

    /// Connect every non-disabled server configured in `config.mcp_servers` concurrently.
    /// Results are stored sorted by server name so tool registration order is deterministic.
    pub async fn connect_all(config: &Config) -> Self {
        let mut entries: Vec<(String, McpServerConfig)> = config
            .mcp_servers
            .iter()
            .map(|(name, server)| {
                let mut server = server.clone();
                server.name = name.clone();
                (name.clone(), server)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Self::connect_entries(entries, config.mcp_timeout_ms, Some(config.cwd.clone())).await
    }

    /// Connect an explicit list of server configs (each config carries its own `name`).
    pub async fn connect_servers(servers: Vec<McpServerConfig>, timeout_ms: u64) -> Self {
        let entries: Vec<(String, McpServerConfig)> = servers
            .into_iter()
            .map(|server| {
                let name = server.display_name().to_string();
                (name, server)
            })
            .collect();
        Self::connect_entries(entries, timeout_ms, None).await
    }

    async fn connect_entries(
        entries: Vec<(String, McpServerConfig)>,
        timeout_ms: u64,
        cwd: Option<PathBuf>,
    ) -> Self {
        // Duplicate server names (e.g. `connect_servers` given two configs with the same
        // name, or `a__b`/`a` name-shape collisions) are collapsed before connecting: the
        // first entry wins and the rest are dropped with a warning so tools are never
        // registered twice.
        let mut seen_names = std::collections::HashSet::new();
        let entries: Vec<(String, McpServerConfig)> = entries
            .into_iter()
            .filter(|(name, _)| {
                if seen_names.insert(name.clone()) {
                    true
                } else {
                    tracing::warn!(server = %name, "duplicate MCP server name in config; ignoring later entry");
                    false
                }
            })
            .collect();
        let manager_cwd = cwd.clone().unwrap_or_else(|| {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        });
        let mut entries = entries;
        for (_, config) in entries.iter_mut() {
            fill_default_cwd(config, &manager_cwd);
        }
        let futures: Vec<_> = entries
            .iter()
            .map(|(name, config)| {
                let name = name.clone();
                let config = config.clone();
                let manager_cwd = manager_cwd.clone();
                async move {
                    if config.disabled {
                        ConnectAttempt::Disabled
                    } else {
                        ConnectAttempt::Done(
                            connect_data(&name, &config, timeout_ms, &manager_cwd).await,
                        )
                    }
                }
            })
            .collect();
        let outcomes = join_all(futures).await;

        let mut servers = Vec::with_capacity(entries.len());
        let mut prompts_map = HashMap::new();
        for ((name, config), outcome) in entries.into_iter().zip(outcomes.into_iter()) {
            match outcome {
                ConnectAttempt::Disabled => {
                    tracing::info!(server = %name, "MCP server disabled by config");
                    servers.push(ServerEntry {
                        name,
                        config,
                        enabled: false,
                        status: "disabled".to_string(),
                        last_error: None,
                        latency_ms: None,
                        client: None,
                        tools: Vec::new(),
                        tool_infos: Vec::new(),
                        instructions: None,
                        has_resources: false,
                        consecutive_failures: 0,
                        last_seen_tools_version: 0,
                        last_seen_prompts_version: 0,
                        last_health_probe: None,
                        refreshing: Arc::new(AtomicBool::new(false)),
                        reconnecting: Arc::new(AtomicBool::new(false)),
                        last_reconnect_attempt: None,
                    });
                }
                ConnectAttempt::Done(Ok(data)) => {
                    tracing::info!(server = %name, tools = data.tools.len(), "MCP server connected");
                    prompts_map.insert(name.clone(), data.prompts);
                    servers.push(ServerEntry {
                        name,
                        config,
                        enabled: true,
                        status: "connected".to_string(),
                        last_error: None,
                        latency_ms: Some(data.latency_ms),
                        client: Some(data.client),
                        tools: data.tools,
                        tool_infos: data.tool_infos,
                        instructions: data.instructions,
                        has_resources: data.has_resources,
                        consecutive_failures: 0,
                        last_seen_tools_version: data.last_seen_tools_version,
                        last_seen_prompts_version: data.last_seen_prompts_version,
                        last_health_probe: Some(Instant::now()),
                        refreshing: Arc::new(AtomicBool::new(false)),
                        reconnecting: Arc::new(AtomicBool::new(false)),
                        last_reconnect_attempt: None,
                    });
                }
                ConnectAttempt::Done(Err(err)) => {
                    let message = err.to_string();
                    tracing::debug!(server = %name, error = %message, "MCP server connection failed");
                    servers.push(ServerEntry {
                        name,
                        config,
                        enabled: true,
                        status: "failed".to_string(),
                        last_error: Some(message),
                        latency_ms: None,
                        client: None,
                        tools: Vec::new(),
                        tool_infos: Vec::new(),
                        instructions: None,
                        has_resources: false,
                        consecutive_failures: 0,
                        last_seen_tools_version: 0,
                        last_seen_prompts_version: 0,
                        last_health_probe: None,
                        refreshing: Arc::new(AtomicBool::new(false)),
                        reconnecting: Arc::new(AtomicBool::new(false)),
                        last_reconnect_attempt: None,
                    });
                }
            }
        }
        Self {
            core: Arc::new(ManagerCore {
                servers: RwLock::new(servers),
                prompts: AsyncRwLock::new(prompts_map),
                timeout_ms,
                registry: Mutex::new(None),
                last_probe_started: Mutex::new(None),
            }),
            cwd: RwLock::new(manager_cwd),
        }
    }

    fn read_servers(&self) -> std::sync::RwLockReadGuard<'_, Vec<ServerEntry>> {
        self.core.read_servers()
    }

    fn write_servers(&self) -> std::sync::RwLockWriteGuard<'_, Vec<ServerEntry>> {
        self.core.write_servers()
    }

    /// Attach the shared `Arc<ToolRegistry>` (weakly) so background hot-reload / list_changed
    /// refreshes keep registered MCP tools up to date.
    pub fn attach_tool_registry(&self, registry: &Arc<ToolRegistry>) {
        *self.core.registry.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::downgrade(registry));
    }

    /// Override working directory used for `.0xsy/settings.json` persistence.
    pub fn with_cwd(self, cwd: impl Into<PathBuf>) -> Self {
        *self.cwd.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = cwd.into();
        self
    }

    /// Working directory used for project settings persistence.
    pub fn cwd(&self) -> PathBuf {
        self.cwd.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// Configured request timeout (ms).
    pub fn timeout_ms(&self) -> u64 {
        self.core.timeout_ms
    }

    /// Whether no server is configured.
    pub fn is_empty(&self) -> bool {
        self.read_servers().is_empty()
    }

    /// Whether a server with `name` is configured (including disabled / failed servers).
    pub fn has_server(&self, name: &str) -> bool {
        self.read_servers().iter().any(|entry| entry.name == name)
    }

    /// Stored (unexpanded) config for one server, if known.
    pub fn server_config(&self, name: &str) -> Option<McpServerConfig> {
        self.read_servers()
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.config.clone())
    }

    /// `(name, state)` for every configured server, in registration order.
    pub fn servers(&self) -> Vec<(String, McpServerState)> {
        self.read_servers().iter().map(|entry| (entry.name.clone(), entry.legacy_state())).collect()
    }

    /// State of one server.
    pub fn state(&self, server: &str) -> Option<McpServerState> {
        self.read_servers().iter().find(|entry| entry.name == server).map(ServerEntry::legacy_state)
    }

    /// `(name, error)` for every server whose connection failed.
    pub fn failed_servers(&self) -> Vec<(String, String)> {
        self.read_servers()
            .iter()
            .filter(|entry| entry.enabled && entry.status == "failed")
            .map(|entry| {
                (
                    entry.name.clone(),
                    entry.last_error.clone().unwrap_or_else(|| "unknown error".to_string()),
                )
            })
            .collect()
    }

    /// Names of disabled servers (`status == "disabled"`).
    pub fn disabled_servers(&self) -> Vec<String> {
        self.read_servers()
            .iter()
            .filter(|entry| !entry.enabled || entry.status == "disabled")
            .map(|entry| entry.name.clone())
            .collect()
    }

    /// Names of servers that were still pending at the time of the call.
    pub fn pending_servers(&self) -> Vec<String> {
        self.read_servers()
            .iter()
            .filter(|entry| entry.status == "connecting")
            .map(|entry| entry.name.clone())
            .collect()
    }

    /// Names of connected servers.
    pub fn connected_servers(&self) -> Vec<String> {
        self.read_servers().iter().filter(|entry| entry.is_running()).map(|entry| entry.name.clone()).collect()
    }

    /// Whether at least one server is connected.
    pub fn has_connected_servers(&self) -> bool {
        self.read_servers().iter().any(ServerEntry::is_running)
    }

    /// The client of a connected server.
    pub fn client(&self, server: &str) -> Option<Arc<McpClient>> {
        self.read_servers()
            .iter()
            .find(|entry| entry.name == server && entry.is_running())
            .and_then(|entry| entry.client.clone())
    }

    /// Tools of all connected servers, in server / discovery order, deduplicated by
    /// model-facing name (the first server wins on collision; a warning is logged).
    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        let servers = self.read_servers();
        let tools = servers
            .iter()
            .filter(|entry| entry.is_running())
            .flat_map(|entry| entry.tools.iter().cloned());
        dedup_tools_by_name(tools)
    }

    /// Model-facing names of all connected-server tools.
    pub fn tool_names(&self) -> Vec<String> {
        self.tools().iter().map(|tool| tool.name().to_string()).collect()
    }

    /// `# MCP Server Instructions` section for the system prompt, or `None` when no
    /// connected server provided instructions.
    pub fn instructions_section(&self) -> Option<String> {
        let mut blocks: Vec<String> = Vec::new();
        for entry in self.read_servers().iter().filter(|entry| entry.is_running()) {
            if let Some(instructions) =
                entry.instructions.as_deref().map(str::trim).filter(|instructions| !instructions.is_empty())
            {
                blocks.push(format!("## {}\n{instructions}", entry.name));
            }
        }
        if blocks.is_empty() {
            return None;
        }
        Some(format!("# MCP Server Instructions\n\n{}", blocks.join("\n\n")))
    }

    /// Whether any connected server exposes a tool that is deferred by default.
    pub fn has_deferred_tools(&self) -> bool {
        self.tools().iter().any(|tool| tool.should_defer() && !tool.always_load())
    }

    /// Human-readable one-line-per-server status summary for logs.
    pub fn status_summary(&self) -> String {
        let servers = self.read_servers();
        if servers.is_empty() {
            return "no MCP servers configured".to_string();
        }
        servers
            .iter()
            .map(|entry| match entry.status.as_str() {
                "connecting" => format!("{}: pending", entry.name),
                "connected" => format!("{}: connected ({} tools)", entry.name, entry.tools.len()),
                "disabled" => format!("{}: disabled", entry.name),
                "failed" => format!("{}: failed ({})", entry.name, entry.last_error.as_deref().unwrap_or("error")),
                other => format!("{}: {other}", entry.name),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// List resources from `server`, or from every connected server when `None`.
    pub async fn resources_list(&self, server: Option<&str>) -> Result<Vec<ServerResource>, McpError> {
        match server {
            Some(name) => {
                let client = self.require_client(name)?;
                let resources = client.list_resources().await?;
                Ok(resources.into_iter().map(|resource| ServerResource { server: name.to_string(), resource }).collect())
            }
            None => {
                let clients: Vec<(String, Arc<McpClient>)> = self
                    .read_servers()
                    .iter()
                    .filter(|entry| entry.is_running())
                    .filter_map(|entry| entry.client.clone().map(|c| (entry.name.clone(), c)))
                    .collect();
                let mut out = Vec::new();
                for (name, client) in clients {
                    let resources = client.list_resources().await?;
                    for resource in resources {
                        out.push(ServerResource { server: name.clone(), resource });
                    }
                }
                Ok(out)
            }
        }
    }

    /// Read one resource (`uri`) from a connected `server`.
    pub async fn resources_read(&self, server: &str, uri: &str) -> Result<McpReadResourceResult, McpError> {
        let client = self.require_client(server)?;
        client.read_resource(uri).await
    }

    fn require_client(&self, name: &str) -> Result<Arc<McpClient>, McpError> {
        let servers = self.read_servers();
        let entry = servers.iter().find(|entry| entry.name == name).ok_or_else(|| {
            let known: Vec<&str> = servers.iter().map(|entry| entry.name.as_str()).collect();
            let known = if known.is_empty() { "none".to_string() } else { known.join(", ") };
            McpError::Transport(format!("unknown MCP server `{name}` (configured: {known})"))
        })?;
        if let Some(client) = &entry.client {
            if entry.is_running() {
                return Ok(Arc::clone(client));
            }
        }
        Err(McpError::Transport(server_unavailable_message(name, &entry.legacy_state())))
    }

    // -----------------------------------------------------------------------
    // Runtime status, reconnect, enable/disable
    // -----------------------------------------------------------------------

    /// Cached status of all configured servers. Returns immediately without connecting to
    /// any server, and triggers a non-blocking `check_tools_changed` pass for servers whose
    /// `notifications/tools/list_changed` counter advanced.
    pub async fn server_statuses(&self) -> Vec<McpServerStatusInfo> {
        self.check_tools_changed();
        self.spawn_periodic_refresh();
        self.all_status_infos().await
    }

    /// Spawn a non-blocking periodic health / reconnect pass (`refresh_once` semantics) on
    /// the current tokio runtime. Internally gated by `MIN_HEALTH_PROBE_INTERVAL` so frequent
    /// polling never spawns overlapping work.
    pub fn spawn_periodic_refresh(&self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let core = Arc::clone(&self.core);
        runtime.spawn(async move {
            run_periodic_probes(&core, false).await;
        });
    }

    async fn all_status_infos(&self) -> Vec<McpServerStatusInfo> {
        let prompts_snapshot = self.core.prompts.read().await.clone();
        self.read_servers()
            .iter()
            .map(|entry| {
                let prompts = prompts_snapshot.get(&entry.name).cloned().unwrap_or_default();
                entry.status_info(prompts)
            })
            .collect()
    }

    pub async fn status_info_for(&self, name: &str) -> Result<McpServerStatusInfo, String> {
        let prompts = self.core.prompts.read().await.get(name).cloned().unwrap_or_default();
        self.read_servers()
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.status_info(prompts))
            .ok_or_else(|| format!("unknown MCP server `{name}`"))
    }

    /// Reconnect one server: close its old client, run `initialize` + `tools/list` +
    /// `prompts/list` and replace its tools in `registry` (or the attached registry).
    ///
    /// Returns `Err("unknown ...")` for an unknown server name. For a known server returns
    /// `Ok(info)` describing the outcome (`status == "connected"` on success, `"failed"`
    /// with `error` when the server could not be reached).
    pub async fn reconnect_server(
        &self,
        name: &str,
        registry: Option<&ToolRegistry>,
    ) -> Result<McpServerStatusInfo, String> {
        let (config, reconnect_flag, disabled_now) = {
            let servers = self.read_servers();
            let entry = servers
                .iter()
                .find(|entry| entry.name == name)
                .ok_or_else(|| format!("unknown MCP server `{name}`"))?;
            (entry.config.clone(), Arc::clone(&entry.reconnecting), !entry.enabled || entry.status == "disabled")
        };
        if disabled_now {
            return self.status_info_for(name).await;
        }

        if reconnect_flag.swap(true, Ordering::SeqCst) {
            return self.status_info_for(name).await;
        }
        let manager_cwd = self.cwd();
        self.core.reconnect_inner(name, &config, &manager_cwd).await;
        reconnect_flag.store(false, Ordering::SeqCst);
        self.core.sync_server_tools(name, registry);
        self.status_info_for(name).await
    }

    /// Enable or disable one MCP server at runtime and persist `mcp_servers.<name>.disabled`
    /// into the appropriate `settings.json` (project layer if it defines the server, else
    /// user settings `<OXSY_HOME>/settings.json` / `~/.0xsy/settings.json`).
    ///
    /// * `enabled = false`: closes the client, removes `mcp__<name>__*` tools from `registry`
    ///   and sets `status = "disabled"`.
    /// * `enabled = true`: connects and registers tools; `status` becomes `"connected"` (or
    ///   `"failed"` with `error` recorded if the server cannot be reached; `enabled` stays `true`).
    pub async fn set_server_enabled(
        &self,
        name: &str,
        enabled: bool,
        registry: &ToolRegistry,
    ) -> Result<McpServerStatusInfo, String> {
        if !self.has_server(name) {
            return Err(format!("unknown MCP server `{name}`"));
        }
        self.persist_disabled(name, !enabled).inspect_err(|err| {
            tracing::warn!(server = %name, error = %err, "failed to persist MCP disabled flag");
        })?;

        let (old_client, config) = {
            let mut servers = self.write_servers();
            let entry = servers.iter_mut().find(|entry| entry.name == name).expect("has_server checked");
            let old_client = entry.client.take();
            entry.enabled = enabled;
            entry.config.disabled = !enabled;
            if !enabled {
                entry.status = "disabled".to_string();
                entry.last_error = None;
                entry.latency_ms = None;
                entry.tools.clear();
                entry.tool_infos.clear();
                entry.instructions = None;
                entry.has_resources = false;
                entry.consecutive_failures = 0;
            } else {
                entry.status = "connecting".to_string();
                entry.last_error = None;
            }
            (old_client, entry.config.clone())
        };
        if let Some(old) = old_client {
            old.close().await;
        }

        if !enabled {
            registry.replace_mcp_server_tools(name, Vec::new());
            self.core.prompts.write().await.remove(name);
            return self.status_info_for(name).await;
        }

        let manager_cwd = self.cwd();
        match connect_data(name, &config, self.core.timeout_ms, &manager_cwd).await {
            Ok(data) => {
                {
                    let mut servers = self.write_servers();
                    if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                        if entry.enabled {
                            entry.client = Some(Arc::clone(&data.client));
                            entry.tools = data.tools;
                            entry.tool_infos = data.tool_infos;
                            entry.instructions = data.instructions;
                            entry.has_resources = data.has_resources;
                            entry.latency_ms = Some(data.latency_ms);
                            entry.status = "connected".to_string();
                            entry.last_error = None;
                            entry.consecutive_failures = 0;
                            entry.last_seen_tools_version = data.last_seen_tools_version;
                            entry.last_seen_prompts_version = data.last_seen_prompts_version;
                            entry.last_health_probe = Some(Instant::now());
                        }
                    }
                }
                self.core.prompts.write().await.insert(name.to_string(), data.prompts);
                registry.replace_mcp_server_tools(name, self.core.tools_for_server(name));
                ensure_tool_search(registry);
            }
            Err(err) => {
                {
                    let mut servers = self.write_servers();
                    if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                        if entry.enabled {
                            entry.status = "failed".to_string();
                            entry.client = None;
                        }
                        entry.last_error = Some(err.to_string());
                        entry.tools.clear();
                        entry.tool_infos.clear();
                    }
                }
                registry.replace_mcp_server_tools(name, Vec::new());
            }
        }
        self.status_info_for(name).await
    }

    /// Add a newly configured server to the runtime, connect it unless `config.disabled`, and
    /// register its tools in `registry`. Config persistence is handled by the caller.
    pub async fn add_server(
        &self,
        mut config: McpServerConfig,
        registry: &ToolRegistry,
    ) -> Result<McpServerStatusInfo, String> {
        let name = config.name.trim().to_string();
        if name.is_empty() {
            return Err("MCP server name must not be empty".to_string());
        }
        config.name = name.clone();
        {
            let mut servers = self.write_servers();
            if servers.iter().any(|entry| entry.name == name) {
                return Err(format!("MCP server `{name}` already exists"));
            }
            servers.push(Self::placeholder_entry(&name, &config));
            servers.sort_by(|a, b| a.name.cmp(&b.name));
        }
        self.apply_config_to_server(&name, config, registry).await?;
        self.status_info_for(&name).await
    }

    /// Replace one existing server's config at runtime, close its old client, reconnect (unless
    /// disabled), and update registered tools. Config persistence is handled by the caller.
    pub async fn update_server(
        &self,
        name: &str,
        mut config: McpServerConfig,
        registry: &ToolRegistry,
    ) -> Result<McpServerStatusInfo, String> {
        if !self.has_server(name) {
            return Err(format!("unknown MCP server `{name}`"));
        }
        config.name = name.to_string();
        self.apply_config_to_server(name, config, registry).await?;
        self.status_info_for(name).await
    }

    /// Remove a server from the runtime, close its client, unregister its tools and clear prompts.
    /// Config persistence is handled by the caller.
    pub async fn remove_server(&self, name: &str, registry: &ToolRegistry) -> Result<(), String> {
        let old_client = {
            let mut servers = self.write_servers();
            let Some(pos) = servers.iter().position(|entry| entry.name == name) else {
                return Err(format!("unknown MCP server `{name}`"));
            };
            let mut entry = servers.remove(pos);
            entry.client.take()
        };
        if let Some(old) = old_client {
            old.close().await;
        }
        registry.replace_mcp_server_tools(name, Vec::new());
        self.core.prompts.write().await.remove(name);
        Ok(())
    }

    fn placeholder_entry(name: &str, config: &McpServerConfig) -> ServerEntry {
        ServerEntry {
            name: name.to_string(),
            config: config.clone(),
            enabled: !config.disabled,
            status: if config.disabled { "disabled".to_string() } else { "connecting".to_string() },
            last_error: None,
            latency_ms: None,
            client: None,
            tools: Vec::new(),
            tool_infos: Vec::new(),
            instructions: None,
            has_resources: false,
            consecutive_failures: 0,
            last_seen_tools_version: 0,
            last_seen_prompts_version: 0,
            last_health_probe: None,
            refreshing: Arc::new(AtomicBool::new(false)),
            reconnecting: Arc::new(AtomicBool::new(false)),
            last_reconnect_attempt: None,
        }
    }

    /// Shared runtime apply for add/update: detach and close the old client outside locks, clear
    /// tools/prompts, then connect the new config (unless disabled) and sync registry tools.
    async fn apply_config_to_server(
        &self,
        name: &str,
        mut config: McpServerConfig,
        registry: &ToolRegistry,
    ) -> Result<(), String> {
        let manager_cwd = self.cwd();
        fill_default_cwd(&mut config, &manager_cwd);
        let (old_client, enabled) = {
            let mut servers = self.write_servers();
            let entry = servers
                .iter_mut()
                .find(|entry| entry.name == name)
                .ok_or_else(|| format!("unknown MCP server `{name}`"))?;
            let old_client = entry.client.take();
            entry.config = config.clone();
            entry.enabled = !config.disabled;
            entry.tools.clear();
            entry.tool_infos.clear();
            entry.instructions = None;
            entry.has_resources = false;
            entry.consecutive_failures = 0;
            entry.latency_ms = None;
            entry.last_error = None;
            entry.status = if config.disabled { "disabled".to_string() } else { "connecting".to_string() };
            (old_client, entry.enabled)
        };
        if let Some(old) = old_client {
            old.close().await;
        }
        registry.replace_mcp_server_tools(name, Vec::new());
        self.core.prompts.write().await.remove(name);

        if !enabled {
            return Ok(());
        }

        match connect_data(name, &config, self.core.timeout_ms, &manager_cwd).await {
            Ok(data) => {
                let applied = {
                    let mut servers = self.write_servers();
                    if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                        if entry.enabled {
                            entry.client = Some(Arc::clone(&data.client));
                            entry.tools = data.tools;
                            entry.tool_infos = data.tool_infos;
                            entry.instructions = data.instructions;
                            entry.has_resources = data.has_resources;
                            entry.latency_ms = Some(data.latency_ms);
                            entry.status = "connected".to_string();
                            entry.last_error = None;
                            entry.consecutive_failures = 0;
                            entry.last_seen_tools_version = data.last_seen_tools_version;
                            entry.last_seen_prompts_version = data.last_seen_prompts_version;
                            entry.last_health_probe = Some(Instant::now());
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if applied {
                    self.core.prompts.write().await.insert(name.to_string(), data.prompts);
                    self.core.sync_server_tools(name, Some(registry));
                }
            }
            Err(err) => {
                {
                    let mut servers = self.write_servers();
                    if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                        if entry.enabled {
                            entry.status = "failed".to_string();
                            entry.client = None;
                        }
                        entry.last_error = Some(err.to_string());
                        entry.tools.clear();
                        entry.tool_infos.clear();
                    }
                }
                registry.replace_mcp_server_tools(name, Vec::new());
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // tools/list_changed hot reload & health refresh
    // -----------------------------------------------------------------------

    /// Non-blocking check for servers whose `tools/list_changed` or
    /// `prompts/list_changed` notification counter moved since the last observed value.
    /// Spawns at most one refresh task per server at a time (per-server `AtomicBool`
    /// re-entry guard).
    pub fn check_tools_changed(&self) {
        let candidates: Vec<(String, Arc<McpClient>, bool, bool, Arc<AtomicBool>)> = self
            .read_servers()
            .iter()
            .filter(|entry| entry.is_running() && entry.client.is_some())
            .filter_map(|entry| {
                let client = entry.client.as_ref().unwrap();
                let tools_changed = client.tools_list_version_now() != entry.last_seen_tools_version;
                let prompts_changed =
                    client.prompts_list_version_now() != entry.last_seen_prompts_version;
                (tools_changed || prompts_changed).then(|| {
                    (
                        entry.name.clone(),
                        Arc::clone(client),
                        tools_changed,
                        prompts_changed,
                        Arc::clone(&entry.refreshing),
                    )
                })
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let core = Arc::clone(&self.core);

        for (name, client, tools_changed, prompts_changed, flag) in candidates {
            if flag.swap(true, Ordering::SeqCst) {
                continue;
            }
            let core = Arc::clone(&core);
            runtime.spawn(async move {
                refresh_changed_for_client(&core, &name, &client, tools_changed, prompts_changed)
                    .await;
                flag.store(false, Ordering::SeqCst);
            });
        }
    }

    /// Run one coalesced health + tool-refresh pass (meant to be called periodically, e.g.
    /// every ~15s by a caller or management poll). Pure health probes are spaced at least
    /// `MIN_HEALTH_PROBE_INTERVAL` apart so frequent management polling cannot hammer servers;
    /// `tools/list_changed` checks run unthrottled via `server_statuses` / `check_tools_changed`.
    /// Connected servers with >= 3 consecutive failed probes attempt a throttled reconnect.
    pub async fn refresh_once(&self) {
        run_periodic_probes(&self.core, false).await;
    }

    /// Same as [`Self::refresh_once`] but bypasses the periodic-probe spacing gate (tests /
    /// explicit maintenance triggers).
    pub async fn refresh_once_unthrottled(&self) {
        run_periodic_probes(&self.core, true).await;
    }

    // -----------------------------------------------------------------------
    // MCP prompts
    // -----------------------------------------------------------------------

    /// Cached prompts for `server` from the most recent `prompts/list`.
    pub async fn prompts_for(&self, server: &str) -> Vec<PromptDef> {
        self.core.prompts.read().await.get(server).cloned().unwrap_or_default()
    }

    /// Replace cached prompts for a server (tests / manual refresh).
    pub async fn set_server_prompts(&self, server: &str, prompts: Vec<PromptDef>) {
        self.core.prompts.write().await.insert(server.to_string(), prompts);
    }

    /// Expand `/mcp__<server>__<prompt> [args...]` via `prompts/get`.
    ///
    /// * Returns `None` when `input` is not a `/mcp__...` invocation, lacks the second `__`
    ///   separator, or names an unknown server / prompt (not in the cached `prompts/list`).
    /// * Positional tokens are bound to declared arguments required-first then declaration
    ///   order; explicit `key=value` tokens override any value for that argument name.
    /// * On success returns `<mcp-prompt server="..." name="...">\n<text>\n</mcp-prompt>`.
    /// * If the prompt exists but invocation fails (server disconnected / RPC error), returns
    ///   `Some("error: MCP prompt <server>__<prompt> failed: <reason>")` so the model or user
    ///   sees an actionable explanation instead of raw unparsed text.
    pub async fn expand_mcp_slash_command(&self, input: &str) -> Option<String> {
        let trimmed = input.trim_start();
        let rest = trimmed.strip_prefix('/')?;
        let mut parts = rest.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("");
        let args_str = parts.next().unwrap_or("").trim();
        if !cmd.starts_with("mcp__") {
            return None;
        }
        let target = cmd.strip_prefix("mcp__")?;
        let (server, prompt_name) = target.split_once("__")?;
        if server.is_empty() || prompt_name.is_empty() {
            return None;
        }

        let def: PromptDef = {
            let prompts = self.core.prompts.read().await;
            prompts.get(server)?.iter().find(|p| p.name == prompt_name).cloned()?
        };

        let mut map: HashMap<String, String> = HashMap::new();
        let mut positional: Vec<String> = Vec::new();
        for token in args_str.split_whitespace() {
            if let Some((key, value)) = token.split_once('=') {
                if !key.is_empty() {
                    map.insert(key.to_string(), value.to_string());
                    continue;
                }
            }
            positional.push(token.to_string());
        }

        let mut pos_iter = positional.into_iter();
        for arg in def.arguments.iter().filter(|a| a.required).chain(def.arguments.iter().filter(|a| !a.required)) {
            if map.contains_key(&arg.name) {
                continue;
            }
            if let Some(value) = pos_iter.next() {
                map.insert(arg.name.clone(), value);
            }
        }

        let Some(client) = self.client(server) else {
            return Some(format!(
                "error: MCP prompt {server}__{prompt_name} failed: MCP server `{server}` is not connected"
            ));
        };
        match client.get_prompt(prompt_name, map).await {
            Ok(result) => {
                let body = result.combined_text();
                Some(format!("<mcp-prompt server=\"{server}\" name=\"{prompt_name}\">\n{body}\n</mcp-prompt>"))
            }
            Err(err) => Some(format!("error: MCP prompt {server}__{prompt_name} failed: {err}")),
        }
    }

    // -----------------------------------------------------------------------
    // settings.json persistence for `mcp_servers.<name>.disabled`
    // -----------------------------------------------------------------------

    fn persist_disabled(&self, name: &str, disabled: bool) -> Result<PathBuf, String> {
        persist_mcp_disabled(&self.cwd(), name, disabled)
    }
}

async fn run_periodic_probes(core: &Arc<ManagerCore>, force: bool) {
    {
        let mut last = core.last_probe_started.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !force {
            if let Some(prev) = *last {
                if prev.elapsed() < MIN_HEALTH_PROBE_INTERVAL {
                    return;
                }
            }
        }
        *last = Some(Instant::now());
    }

    let timeout_ms = core.timeout_ms;
    let candidates: Vec<(String, McpServerConfig, Arc<McpClient>, Arc<AtomicBool>, Arc<AtomicBool>)> = core
        .read_servers()
        .iter()
        .filter(|entry| entry.is_running() && entry.client.is_some())
        .filter_map(|entry| {
            entry.client.as_ref().map(|client| {
                (
                    entry.name.clone(),
                    entry.config.clone(),
                    Arc::clone(client),
                    Arc::clone(&entry.refreshing),
                    Arc::clone(&entry.reconnecting),
                )
            })
        })
        .collect();

    join_all(candidates.into_iter().map(|(name, config, client, refresh_flag, reconnect_flag)| {
        let core = Arc::clone(core);
        async move {
            if refresh_flag.swap(true, Ordering::SeqCst) {
                return;
            }
            let probe = client.list_tools();
            let probe_result = if timeout_ms == 0 {
                probe.await
            } else {
                match tokio::time::timeout(Duration::from_millis(timeout_ms), probe).await {
                    Ok(result) => result,
                    Err(_) => Err(McpError::Timeout { method: "tools/list".to_string(), timeout_ms }),
                }
            };

            match probe_result {
                Ok(defs) => {
                    refresh_flag.store(false, Ordering::SeqCst);
                    apply_tool_defs(&core, &name, &client, defs);
                }
                Err(err) => {
                    let should_try_reconnect = {
                        let mut servers = core.write_servers();
                        if let Some(entry) = servers.iter_mut().find(|e| e.name == name) {
                            if !entry.client.as_ref().is_some_and(|c| Arc::ptr_eq(c, &client)) {
                                refresh_flag.store(false, Ordering::SeqCst);
                                return;
                            }
                            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                            entry.last_error = Some(err.to_string());
                            let cooldown_ready = entry
                                .last_reconnect_attempt
                                .map(|t| t.elapsed() >= RECONNECT_COOLDOWN)
                                .unwrap_or(true);
                            entry.consecutive_failures >= MAX_CONSECUTIVE_FAILURES && cooldown_ready
                        } else {
                            false
                        }
                    };
                    refresh_flag.store(false, Ordering::SeqCst);
                    if should_try_reconnect && !reconnect_flag.swap(true, Ordering::SeqCst) {
                        core.reconnect_inner(&name, &config, std::path::Path::new(".")).await;
                        core.sync_server_tools(&name, None);
                        reconnect_flag.store(false, Ordering::SeqCst);
                    }
                }
            }
        }
    }))
    .await;
}

fn apply_tool_defs(
    core: &ManagerCore,
    name: &str,
    client: &Arc<McpClient>,
    defs: Vec<crate::mcp::client::McpToolDef>,
) -> bool {
    let (tools, tool_infos) = build_wrapped_tools(name, client, defs);
    let version_now = client.tools_list_version_now();
    let mut servers = core.write_servers();
    let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) else {
        return false;
    };
    if !entry.client.as_ref().is_some_and(|c| Arc::ptr_eq(c, client)) {
        return false;
    }
    entry.consecutive_failures = 0;
    entry.last_error = None;
    entry.last_health_probe = Some(Instant::now());
    let changed = entry.tool_infos != tool_infos || entry.last_seen_tools_version != version_now;
    if changed {
        entry.tools = tools;
        entry.tool_infos = tool_infos;
        entry.last_seen_tools_version = version_now;
    }
    drop(servers);
    if changed {
        core.sync_server_tools(name, None);
    }
    changed
}

/// Refresh the tools and/or prompts cache of one server after a `list_changed` notification.
async fn refresh_changed_for_client(
    core: &Arc<ManagerCore>,
    name: &str,
    client: &Arc<McpClient>,
    tools_changed: bool,
    prompts_changed: bool,
) {
    let timeout_ms = core.timeout_ms;
    if tools_changed {
        let result = if timeout_ms == 0 {
            client.list_tools().await
        } else {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), client.list_tools()).await {
                Ok(result) => result,
                Err(_) => Err(McpError::Timeout { method: "tools/list".to_string(), timeout_ms }),
            }
        };
        if let Ok(defs) = result {
            apply_tool_defs(core, name, client, defs);
        }
    }
    if prompts_changed {
        let result = if timeout_ms == 0 {
            client.list_prompts().await
        } else {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), client.list_prompts()).await
            {
                Ok(result) => result,
                Err(_) => Err(McpError::Timeout {
                    method: "prompts/list".to_string(),
                    timeout_ms,
                }),
            }
        };
        if let Ok(prompts) = result {
            let version_now = client.prompts_list_version_now();
            let still_current = {
                let mut servers = core.write_servers();
                if let Some(entry) = servers.iter_mut().find(|entry| entry.name == name) {
                    if entry.client.as_ref().is_some_and(|c| Arc::ptr_eq(c, client)) {
                        entry.last_seen_prompts_version = version_now;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if still_current {
                core.prompts.write().await.insert(name.to_string(), prompts);
            }
        }
    }
}

fn server_unavailable_message(server: &str, state: &McpServerState) -> String {
    match state {
        McpServerState::Pending => format!("MCP server `{server}` is still connecting (pending)"),
        McpServerState::Failed(error) => format!("MCP server `{server}` is not connected (failed: {error})"),
        McpServerState::Connected => format!("MCP server `{server}` is not connected"),
        McpServerState::Disabled => format!("MCP server `{server}` is disabled"),
    }
}

/// Write `mcp_servers.<name>.disabled` into `<cwd>/.0xsy/settings.json` when that file
/// defines `<name>`, otherwise into the user settings (`oxsy_home_dir()/settings.json`,
/// honoring `OXSY_HOME`). Merges into the raw JSON object so every other setting and every
/// other MCP server config (and unknown keys) is preserved untouched.
pub fn persist_mcp_disabled(cwd: &Path, name: &str, disabled: bool) -> Result<PathBuf, String> {
    let project_path = cwd.join(".0xsy").join("settings.json");
    let user_path = crate::config::oxsy_home_dir().map(|home| home.join("settings.json"));

    let defines_server = |path: &Path| -> bool {
        read_json_if_exists(path)
            .ok()
            .flatten()
            .and_then(|value| value.get("mcp_servers").and_then(|m| m.get(name)).cloned())
            .is_some()
    };

    let target = if defines_server(&project_path) {
        Some(project_path.clone())
    } else if user_path.as_ref().is_some_and(|path| defines_server(path)) {
        user_path.clone()
    } else {
        user_path.clone().or(Some(project_path.clone()))
    };
    let Some(path) = target else {
        return Err("cannot determine settings.json path (no home directory or cwd)".to_string());
    };

    let mut root = read_json_if_exists(&path)?.unwrap_or_else(|| serde_json::json!({}));
    if !root.is_object() {
        return Err(format!("{} is not a JSON object", path.display()));
    }
    let obj = root.as_object_mut().expect("checked is_object");
    let mcp = obj.entry("mcp_servers".to_string()).or_insert_with(|| serde_json::json!({}));
    if !mcp.is_object() {
        return Err(format!("{}: `mcp_servers` is not an object", path.display()));
    }
    let server_obj = mcp
        .as_object_mut()
        .expect("checked is_object")
        .entry(name.to_string())
        .or_insert_with(|| serde_json::json!({}));
    if !server_obj.is_object() {
        return Err(format!("{}: `mcp_servers.{name}` is not an object", path.display()));
    }
    server_obj
        .as_object_mut()
        .expect("checked is_object")
        .insert("disabled".to_string(), serde_json::Value::Bool(disabled));

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
    }
    let mut text = serde_json::to_string_pretty(&root).map_err(|err| format!("serialize settings failed: {err}"))?;
    text.push('\n');
    let tmp_path = path.with_extension(format!("json.oxsy-tmp-{}", std::process::id()));
    std::fs::write(&tmp_path, text).map_err(|err| format!("cannot write {}: {err}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, &path).map_err(|err| format!("cannot replace {}: {err}", path.display()))?;
    Ok(path)
}

fn read_json_if_exists(path: &Path) -> Result<Option<serde_json::Value>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Ok(None);
            }
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|err| format!("cannot parse {}: {err}", path.display()))?;
            Ok(Some(value))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

/// What [`register_mcp_tools`] added to a registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpRegistration {
    /// Number of MCP tools registered.
    pub mcp_tools: usize,
    /// Whether `tool_search` was registered (registry had deferred tools).
    pub tool_search: bool,
    /// Whether `list_mcp_resources` / `read_mcp_resource` were registered.
    pub resource_tools: bool,
}

/// Register a connected manager's tools into `registry`: the MCP tools themselves,
/// `tool_search` when any registered tool is deferred, and the MCP resource tools when at
/// least one server is connected. Already-registered tools of the same name are left alone
/// with a warning (never a panic), so calling this twice is harmless for the helper tools
/// and a duplicate MCP tool name can never abort process startup.
pub fn register_mcp_tools(registry: &mut ToolRegistry, manager: &Arc<McpManager>) -> McpRegistration {
    let tools = manager.tools();
    let mut registration = McpRegistration::default();
    for tool in tools {
        if registry.get(tool.name()).is_some() {
            tracing::warn!(tool = %tool.name(), "MCP tool name already registered; skipping");
            continue;
        }
        registry.register(tool);
        registration.mcp_tools += 1;
    }
    if registry.get(TOOL_SEARCH_NAME).is_none() && registry.has_deferred_tools() {
        registry.register(Arc::new(
            ToolSearchTool::new().with_pending_servers(manager.pending_servers()),
        ));
        registration.tool_search = true;
    }
    if manager.has_connected_servers() && registry.get(LIST_MCP_RESOURCES_TOOL).is_none()
    {
        registry.register(Arc::new(ListMcpResourcesTool::new(Arc::clone(manager))));
        registry.register(Arc::new(ReadMcpResourceTool::new(Arc::clone(manager))));
        registration.resource_tools = true;
    }
    registration
}

/// Append the manager's `# MCP Server Instructions` section to `prompt` (no-op when no
/// connected server supplied instructions). Returns whether a section was appended.
pub fn apply_instructions(manager: &McpManager, prompt: &mut SystemPrompt) -> bool {
    match manager.instructions_section() {
        Some(section) => {
            prompt.push_dynamic(section);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::config::McpServerConfig;
    use crate::tools::contract::ToolContext;
    use serde_json::json;
    use std::path::{Path, PathBuf};

    /// Minimal stdio MCP server used by the integration tests. It emits a server notification
    /// before every response (to exercise notification skipping), supports `tools/list`,
    /// `tools/call` (echo, returning a JSON-RPC error for unknown tools), `resources/list`
    /// and `resources/read`.
    const FAKE_SERVER_PY: &str = r#"
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        continue
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if mid is None:
        continue  # notification (e.g. notifications/initialized)
    if method == "initialize":
        send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "starting"}})
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "fake-mcp", "version": "1.0"},
            "instructions": "Use the echo tool to echo messages back.",
        }
    elif method == "tools/list":
        result = {"tools": [
            {
                "name": "echo",
                "description": "Echo a message",
                "inputSchema": {
                    "type": "object",
                    "properties": {"message": {"type": "string"}},
                    "required": ["message"],
                },
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "explode",
                "description": "Always fails with a JSON-RPC error",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            result = {"content": [{"type": "text", "text": "echo:" + str(args.get("message", ""))}]}
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "unknown tool: %s" % name}})
            continue
    elif method == "resources/list":
        result = {"resources": [
            {"uri": "file:///hello.txt", "name": "hello", "description": "greeting", "mimeType": "text/plain"}
        ]}
    elif method == "resources/read":
        result = {"contents": [{"uri": params.get("uri"), "mimeType": "text/plain", "text": "hello resource"}]}
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found: %s" % method}})
        continue
    send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "debug", "data": "reply"}})
    send({"jsonrpc": "2.0", "id": mid, "result": result})
"#;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("oxsy-mcp-{tag}-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn python3_available() -> bool {
        std::process::Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    fn write_fake_server(dir: &Path, script: &str) -> PathBuf {
        let path = dir.join("fake_mcp_server.py");
        std::fs::write(&path, script).unwrap();
        path
    }

    fn ctx() -> ToolContext {
        ToolContext {
            caller_id: None,
            session_id: None,
            project_id: None,
            cwd: PathBuf::from("."),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: std::env::temp_dir(),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    #[test]
    fn empty_manager_has_nothing() {
        let manager = McpManager::empty();
        assert!(manager.is_empty());
        assert!(manager.tools().is_empty());
        assert!(manager.tool_names().is_empty());
        assert_eq!(manager.instructions_section(), None);
        assert!(!manager.has_deferred_tools());
        assert!(!manager.has_connected_servers());
        assert!(manager.failed_servers().is_empty());
        assert!(manager.pending_servers().is_empty());
        assert_eq!(manager.status_summary(), "no MCP servers configured");
        assert_eq!(manager.state("x"), None);

        let mut prompt = SystemPrompt::new();
        assert!(!apply_instructions(&manager, &mut prompt));
        assert!(prompt.dynamic_sections().is_empty());

        let mut registry = ToolRegistry::new();
        let registration = register_mcp_tools(&mut registry, &Arc::new(manager));
        assert_eq!(registration, McpRegistration::default());
        assert!(registry.is_empty());
    }

    #[tokio::test]
    async fn failing_servers_are_recorded_and_do_not_abort_other_servers() {
        if !python3_available() {
            eprintln!("skipping MCP stdio test: python3 is not available");
            return;
        }
        let dir = TempDir::new("fail");
        let script = write_fake_server(dir.path(), FAKE_SERVER_PY);
        let good = McpServerConfig::stdio("good", "python3", vec![script.display().to_string()]);
        let incomplete = McpServerConfig { name: "incomplete".into(), ..Default::default() };
        let bad_spawn = McpServerConfig::stdio("bad-spawn", "oxsy-definitely-missing-command-xyz", vec![]);

        let config = Config {
            mcp_servers: HashMap::from([
                ("good".to_string(), good),
                ("incomplete".to_string(), incomplete),
                ("bad-spawn".to_string(), bad_spawn),
            ]),
            mcp_timeout_ms: 10_000,
            ..Config::default()
        };
        let manager = McpManager::connect_all(&config).await;

        // Server order is sorted by name: bad-spawn, good, incomplete.
        let states: Vec<(String, &str)> = manager.servers().into_iter().map(|(name, state)| (name, state.label())).collect();
        assert_eq!(states, vec![("bad-spawn".to_string(), "failed"), ("good".to_string(), "connected"), ("incomplete".to_string(), "failed")]);

        let failed = manager.failed_servers();
        assert_eq!(failed.len(), 2);
        let incomplete_error = &failed.iter().find(|(name, _)| name == "incomplete").unwrap().1;
        assert!(incomplete_error.contains("missing `command`"), "{incomplete_error}");
        let spawn_error = &failed.iter().find(|(name, _)| name == "bad-spawn").unwrap().1;
        assert!(spawn_error.contains("failed to spawn"), "{spawn_error}");

        // The healthy server still contributes its tools.
        assert_eq!(manager.connected_servers(), vec!["good"]);
        assert_eq!(manager.tool_names(), vec!["mcp__good__echo", "mcp__good__explode"]);
        assert!(manager.pending_servers().is_empty());

        let summary = manager.status_summary();
        assert!(summary.contains("bad-spawn: failed"), "{summary}");
        assert!(summary.contains("good: connected (2 tools)"), "{summary}");
        assert!(summary.contains("incomplete: failed"), "{summary}");
    }

    #[tokio::test]
    async fn disabled_servers_are_not_connected_and_listed() {
        let disabled = McpServerConfig {
            name: "off".into(),
            command: Some("oxsy-definitely-missing-command-xyz".into()),
            disabled: true,
            ..Default::default()
        };
        let manager = McpManager::connect_servers(vec![disabled], 1_000).await;
        assert!(!manager.is_empty());
        assert_eq!(manager.disabled_servers(), vec!["off".to_string()]);
        assert!(manager.connected_servers().is_empty());
        assert!(manager.failed_servers().is_empty());
        assert_eq!(manager.status_summary(), "off: disabled");
        let statuses = manager.server_statuses().await;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].status, "disabled");
        assert!(!statuses[0].enabled);
    }

    #[tokio::test]
    async fn stdio_integration_connect_list_call_instructions_and_resources() {
        if !python3_available() {
            eprintln!("skipping MCP stdio integration test: python3 is not available");
            return;
        }
        let dir = TempDir::new("stdio");
        let script = write_fake_server(dir.path(), FAKE_SERVER_PY);
        let server = McpServerConfig::stdio("fake", "python3", vec![script.display().to_string()]);
        let config = Config {
            mcp_servers: HashMap::from([("fake".to_string(), server)]),
            mcp_timeout_ms: 10_000,
            ..Config::default()
        };

        let manager = Arc::new(McpManager::connect_all(&config).await);
        assert_eq!(manager.state("fake").map(|s| s.label()), Some("connected"));
        assert_eq!(manager.status_summary(), "fake: connected (2 tools)");
        assert!(manager.has_deferred_tools());

        // Initialize result: serverInfo + instructions made it through the handshake.
        let client = manager.client("fake").expect("connected client");
        assert_eq!(client.server_info().unwrap().name, "fake-mcp");
        assert_eq!(client.protocol_version(), Some("2025-06-18"));

        // `# MCP Server Instructions` section for the system prompt.
        let section = manager.instructions_section().expect("instructions section");
        assert!(section.starts_with("# MCP Server Instructions"), "{section}");
        assert!(section.contains("## fake"), "{section}");
        assert!(section.contains("Use the echo tool to echo messages back."), "{section}");
        let mut prompt = SystemPrompt::new();
        assert!(apply_instructions(&manager, &mut prompt));
        assert!(prompt.render().contains("# MCP Server Instructions"));
        assert!(prompt.dynamic_sections().iter().any(|s| s.contains("## fake")));

        // Tools were wrapped as `mcp__fake__<tool>` and are deferred by default.
        assert_eq!(manager.tool_names(), vec!["mcp__fake__echo", "mcp__fake__explode"]);
        let echo = manager.tools().into_iter().find(|tool| tool.name() == "mcp__fake__echo").unwrap();
        assert!(echo.should_defer());
        assert!(!echo.always_load());
        assert!(echo.is_read_only(&json!({})), "readOnlyHint → is_read_only");
        assert!(echo.is_concurrency_safe(&json!({})));

        // End-to-end tool call through the stdio transport.
        let result = echo.call(json!({"message": "hi"}), &ctx()).await.unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(result.content, "echo:hi");
        assert_eq!(result.summary.as_deref(), Some("mcp fake.echo"));

        // A JSON-RPC error returned by the server surfaces as a tool error.
        let explode = manager.tools().into_iter().find(|tool| tool.name() == "mcp__fake__explode").unwrap();
        let err = explode.call(json!({}), &ctx()).await.unwrap_err();
        assert!(err.message.contains("unknown tool: explode"), "{}", err.message);
        let rpc_err = client.request("tools/call", Some(json!({"name": "nope", "arguments": {}}))).await.unwrap_err();
        assert!(matches!(rpc_err, McpError::Rpc { code: -32000, .. }), "{rpc_err:?}");
        assert!(rpc_err.to_string().contains("unknown tool: nope"), "{rpc_err}");

        // Resources: list (all servers / one server) and read.
        let all = manager.resources_list(None).await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].server, "fake");
        assert_eq!(all[0].resource.uri, "file:///hello.txt");
        assert_eq!(all[0].resource.name.as_deref(), Some("hello"));
        assert_eq!(manager.resources_list(Some("fake")).await.unwrap().len(), 1);
        let read = manager.resources_read("fake", "file:///hello.txt").await.unwrap();
        assert_eq!(read.contents[0]["text"], "hello resource");
        let unknown = manager.resources_read("nope", "file:///x").await.unwrap_err();
        assert!(unknown.to_string().contains("unknown MCP server `nope`"), "{unknown}");

        // Registration: MCP tools + tool_search + resource tools.
        let mut registry = ToolRegistry::new();
        let registration = register_mcp_tools(&mut registry, &manager);
        assert_eq!(
            registration,
            McpRegistration { mcp_tools: 2, tool_search: true, resource_tools: true }
        );
        assert!(registry.get("tool_search").is_some());
        assert!(registry.get("list_mcp_resources").is_some());
        assert!(registry.get("read_mcp_resource").is_some());

        // Only tool_search, list/read resources are in the SDK list (MCP tools are deferred).
        let sdk_names: Vec<String> = registry
            .to_sdk_tools()
            .iter()
            .filter_map(|tool| serde_json::to_value(tool).ok()?.get("name")?.as_str().map(str::to_string))
            .collect();
        assert_eq!(sdk_names, vec!["tool_search", "list_mcp_resources", "read_mcp_resource"]);

        // Resource tools call through the manager.
        let list_tool = registry.get("list_mcp_resources").unwrap();
        let listed = list_tool.call(json!({"server": "fake"}), &ctx()).await.unwrap();
        assert!(!listed.is_error);
        assert!(listed.content.contains("[fake] file:///hello.txt (hello) [text/plain] - greeting"), "{}", listed.content);
        let read_tool = registry.get("read_mcp_resource").unwrap();
        let content = read_tool
            .call(json!({"server": "fake", "uri": "file:///hello.txt"}), &ctx())
            .await
            .unwrap();
        assert!(!content.is_error);
        assert_eq!(content.content, "hello resource");
        assert_eq!(content.summary.as_deref(), Some("mcp resource fake file:///hello.txt"));
        let bad_server = read_tool.call(json!({"server": "missing", "uri": "x"}), &ctx()).await.unwrap();
        assert!(bad_server.is_error);
        assert!(bad_server.content.contains("unknown MCP server `missing`"), "{}", bad_server.content);

        // tool_search loads the MCP tool into the registry: next SDK list contains it.
        let ctx_with_tools = ToolContext { tools: Some(Arc::new(registry)), ..ctx() };
        let registry = ctx_with_tools.tools.clone().unwrap();
        let search = registry.get("tool_search").unwrap();
        let found = search
            .call(json!({"query": "select:mcp__fake__echo"}), &ctx_with_tools)
            .await
            .unwrap();
        assert!(found.content.contains("\"name\":\"mcp__fake__echo\""), "{}", found.content);
        assert!(registry.is_activated("mcp__fake__echo"));
        let sdk_names: Vec<String> = registry
            .to_sdk_tools()
            .iter()
            .filter_map(|tool| serde_json::to_value(tool).ok()?.get("name")?.as_str().map(str::to_string))
            .collect();
        assert!(sdk_names.contains(&"mcp__fake__echo".to_string()), "{sdk_names:?}");
    }

    #[tokio::test]
    async fn duplicate_server_names_are_deduplicated_before_connecting() {
        // First entry wins; the duplicate (which would try to spawn a missing command) is
        // dropped before any connection attempt.
        let first = McpServerConfig {
            name: "dup".into(),
            command: Some("oxsy-definitely-missing-command-xyz".into()),
            disabled: true,
            ..Default::default()
        };
        let second = McpServerConfig::stdio("dup", "oxsy-definitely-missing-command-xyz", vec![]);
        let manager = McpManager::connect_servers(vec![first, second], 1_000).await;
        assert_eq!(manager.servers().len(), 1);
        assert_eq!(manager.state("dup").map(|s| s.label()), Some("disabled"));
        assert_eq!(manager.status_summary(), "dup: disabled");
    }

    struct NamedTool(&'static str);

    #[async_trait::async_trait]
    impl Tool for NamedTool {
        fn name(&self) -> &str {
            self.0
        }
        fn description(&self) -> &str {
            "named"
        }
        fn input_schema(&self) -> serde_json::Value {
            json!({"type": "object", "properties": {}})
        }
        async fn call(
            &self,
            _input: serde_json::Value,
            _ctx: &ToolContext,
        ) -> Result<crate::tools::contract::ToolResult, crate::tools::contract::ToolError> {
            Ok(crate::tools::contract::ToolResult::ok("ok"))
        }
    }

    #[test]
    fn manager_tools_dedup_by_name_and_register_skips_conflicts() {
        let tools = dedup_tools_by_name(
            vec![
                Arc::new(NamedTool("mcp__a__b")) as Arc<dyn Tool>,
                Arc::new(NamedTool("mcp__a__b")),
                Arc::new(NamedTool("mcp__c__d")),
            ]
            .into_iter(),
        );
        let names: Vec<String> = tools.iter().map(|t| t.name().to_string()).collect();
        assert_eq!(names, vec!["mcp__a__b", "mcp__c__d"]);
    }

    #[tokio::test]
    async fn register_mcp_tools_skips_existing_names_without_panicking() {
        if !python3_available() {
            eprintln!("skipping MCP stdio test: python3 is not available");
            return;
        }
        let dir = TempDir::new("mcp-conflict");
        let script = write_fake_server(dir.path(), FAKE_SERVER_PY);
        let server = McpServerConfig::stdio("fake", "python3", vec![script.display().to_string()]);
        let manager = Arc::new(McpManager::connect_servers(vec![server], 5_000).await);
        assert_eq!(manager.tools().len(), 2);

        let mut registry = ToolRegistry::new();
        let existing: Arc<dyn Tool> = Arc::new(NamedTool("mcp__fake__echo"));
        registry.register(existing);
        let registration = register_mcp_tools(&mut registry, &manager);
        assert_eq!(registration.mcp_tools, 1, "conflicting tool skipped, explode registered");
        assert_eq!(registry.get("mcp__fake__echo").unwrap().description(), "named");
        assert!(registry.get("mcp__fake__explode").is_some());
        // Existing echo + explode + tool_search + list/read_mcp_resource helper tools.
        assert!(registry.get("tool_search").is_some());
        assert!(registry.get("list_mcp_resources").is_some());
        assert!(registry.get("read_mcp_resource").is_some());
        assert_eq!(registry.len(), 5);
    }

    #[tokio::test]
    async fn server_that_exits_immediately_is_reported_as_failed_with_eof_error() {
        if !python3_available() {
            eprintln!("skipping MCP EOF test: python3 is not available");
            return;
        }
        let dir = TempDir::new("eof");
        let script = write_fake_server(dir.path(), "import sys\nsys.stderr.write('bye from fake\\n')\nsys.exit(3)\n");
        let server = McpServerConfig::stdio("crashy", "python3", vec![script.display().to_string()]);
        let manager = McpManager::connect_servers(vec![server], 5_000).await;
        assert_eq!(manager.state("crashy").map(|s| s.label()), Some("failed"));
        let (_, error) = &manager.failed_servers()[0];
        assert!(error.contains("crashy"), "{error}");
        assert!(
            error.contains("failed to write to stdin") || error.contains("closed stdout"),
            "{error}"
        );
        assert!(error.contains("process exited"), "exit status should be reported: {error}");
        assert!(error.contains("bye from fake"), "stderr tail should be reported: {error}");
        assert!(manager.tools().is_empty());
        assert!(manager.instructions_section().is_none());
    }
}

