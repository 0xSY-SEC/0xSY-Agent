//! MCP client: JSON-RPC 2.0 over newline-delimited stdio (design doc §6.3, §6.7).
//!
//! [`McpClient`] performs the MCP handshake (`initialize` request →
//! `notifications/initialized` notification) and then exposes `tools/list` (with cursor
//! pagination), `tools/call`, `resources/list` and `resources/read`. The wire is abstracted
//! behind [`McpTransport`] so unit tests can plug in an in-memory fake; [`StdioTransport`]
//! spawns a child process and talks JSON-RPC over its stdin/stdout.
//!
//! * One request is in flight at a time (the stdio transport serializes with a
//!   `tokio::sync::Mutex`).
//! * Every request has a timeout (`McpClient` wraps each transport call in
//!   `tokio::time::timeout`).
//! * Server notifications / unrelated messages received while waiting for a response are
//!   ignored; the reader loops until a response with the matching id arrives.
//! * The child process gets a filtered environment (sensitive variables stripped, then
//!   `config.env` applied), its stderr is drained and kept as a short tail for diagnostics,
//!   and it is killed (with its process group on Unix) on drop.

use crate::mcp::config::{McpServerConfig, McpTransportKind};
use crate::mcp::http_client::HttpTransport;
use crate::tools::bash::is_sensitive_env_var;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex as AsyncMutex;

/// MCP protocol revision this client sends in `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Client name reported in `clientInfo`.
pub const MCP_CLIENT_NAME: &str = "oxsy-agent";
/// Client version reported in `clientInfo`.
pub const MCP_CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Default per-request timeout (milliseconds).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
/// Maximum `tools/list` / `resources/list` pages fetched before giving up.
const MAX_LIST_PAGES: usize = 50;
/// How many stderr lines are kept for diagnostics.
const STDERR_TAIL_LINES: usize = 20;

/// Errors produced by the MCP client / transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpError {
    /// Spawn failure, I/O error, EOF or unexpected process exit.
    Transport(String),
    /// Malformed JSON or an invalid response payload.
    Protocol(String),
    /// JSON-RPC error response (`error.code` / `error.message`).
    Rpc { code: i64, message: String, data: Option<Value> },
    /// No response arrived within the configured timeout.
    Timeout { method: String, timeout_ms: u64 },
    /// The configured transport is not supported in this phase.
    Unsupported(String),
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            McpError::Transport(message) | McpError::Protocol(message) | McpError::Unsupported(message) => {
                f.write_str(message)
            }
            McpError::Rpc { code, message, data } => {
                write!(f, "JSON-RPC error {code}: {message}")?;
                if let Some(data) = data {
                    write!(f, " ({data})")?;
                }
                Ok(())
            }
            McpError::Timeout { method, timeout_ms } => {
                write!(f, "MCP request `{method}` timed out after {timeout_ms} ms")
            }
        }
    }
}

impl std::error::Error for McpError {}

/// `serverInfo` from the `initialize` result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerInfo {
    pub name: String,
    pub version: Option<String>,
}

/// Result of the MCP `initialize` request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InitializeResult {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: Option<String>,
    pub capabilities: Value,
    #[serde(rename = "serverInfo")]
    pub server_info: Option<ServerInfo>,
    pub instructions: Option<String>,
}

/// MCP tool behavior hints (`annotations` on a `tools/list` entry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpToolAnnotations {
    #[serde(rename = "readOnlyHint")]
    pub read_only_hint: Option<bool>,
    #[serde(rename = "destructiveHint")]
    pub destructive_hint: Option<bool>,
    #[serde(rename = "idempotentHint")]
    pub idempotent_hint: Option<bool>,
    #[serde(rename = "openWorldHint")]
    pub open_world_hint: Option<bool>,
}

/// One MCP tool definition from `tools/list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpToolDef {
    pub name: String,
    pub description: Option<String>,
    #[serde(rename = "inputSchema")]
    pub input_schema: Option<Value>,
    pub annotations: Option<McpToolAnnotations>,
    #[serde(rename = "_meta")]
    pub meta: Option<Value>,
}

/// Result of `tools/call`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpCallToolResult {
    /// Content blocks (`text`, `image`, `audio`, `resource`, `resource_link`, ...).
    pub content: Vec<Value>,
    #[serde(rename = "isError")]
    pub is_error: bool,
    #[serde(rename = "structuredContent")]
    pub structured_content: Option<Value>,
}

/// One resource entry from `resources/list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpResource {
    pub uri: String,
    pub name: Option<String>,
    pub description: Option<String>,
    #[serde(rename = "mimeType")]
    pub mime_type: Option<String>,
}

/// Result of `resources/read` (contents are kept as raw JSON: `text` or `blob` entries).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpReadResourceResult {
    pub contents: Vec<Value>,
}

/// One argument declared by an MCP prompt (`prompts/list`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PromptArgumentDef {
    pub name: String,
    pub description: Option<String>,
    pub required: bool,
}

/// One MCP prompt definition from `prompts/list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PromptDef {
    pub name: String,
    pub description: String,
    pub arguments: Vec<PromptArgumentDef>,
}

/// One message returned by `prompts/get` (`content` may be a string or content block(s)).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpPromptMessage {
    pub role: String,
    pub content: Value,
}

impl McpPromptMessage {
    /// Extract plain text from `content` (string, `{type:"text",text}`, or an array of blocks).
    pub fn text(&self) -> String {
        prompt_content_text(&self.content)
    }
}

/// Result of `prompts/get`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpGetPromptResult {
    pub description: Option<String>,
    pub messages: Vec<McpPromptMessage>,
}

impl McpGetPromptResult {
    /// Concatenate the text of all returned messages (`\n\n` separated).
    pub fn combined_text(&self) -> String {
        self.messages
            .iter()
            .map(McpPromptMessage::text)
            .filter(|text| !text.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

/// Extract text from an MCP prompt `content` value (string, single block, or block array).
pub fn prompt_content_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Object(map) => map
            .get("text")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_default(),
        Value::Array(blocks) => blocks
            .iter()
            .map(prompt_content_text)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Wire abstraction for an MCP connection. [`StdioTransport`] and
/// [`crate::mcp::http_client::HttpTransport`] are the production implementations; tests plug
/// in an in-memory fake.
#[async_trait]
pub trait McpTransport: Send + Sync {
    /// Send one JSON-RPC request and return its `result` (or the JSON-RPC error).
    async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError>;
    /// Send a JSON-RPC notification (no response expected).
    async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError>;
    /// Close the underlying connection (kill child process / stop HTTP streams).
    async fn close(&self) -> Result<(), McpError> {
        Ok(())
    }

    /// Shared counter incremented on `notifications/tools/list_changed` (HTTP transports).
    fn tools_list_version(&self) -> Option<Arc<AtomicU64>> {
        None
    }
}

// ---------------------------------------------------------------------------
// stdio transport
// ---------------------------------------------------------------------------

/// Newline-delimited JSON-RPC over a child process's stdin/stdout.
pub struct StdioTransport {
    server_name: String,
    conn: AsyncMutex<StdioConnection>,
}

struct StdioConnection {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
}

impl Drop for StdioConnection {
    fn drop(&mut self) {
        // Kill the server and everything it spawned (process group on Unix).
        crate::tools::bash::kill_process_tree(&mut self.child);
    }
}

impl StdioTransport {
    /// Spawn the configured stdio server (without performing the MCP handshake yet).
    pub fn spawn(config: &McpServerConfig) -> Result<Self, McpError> {
        let name = config.display_name().to_string();
        let Some(command) = config
            .command
            .as_deref()
            .map(str::trim)
            .filter(|command| !command.is_empty())
        else {
            let message = config
                .transport_kind()
                .err()
                .unwrap_or_else(|| format!("MCP server `{name}`: missing `command`"));
            return Err(if config.is_remote() || config.is_http() {
                McpError::Unsupported(format!(
                    "{message}; connect_stdio only supports stdio (`command`), not HTTP (`url`)"
                ))
            } else {
                McpError::Transport(message)
            });
        };

        let mut cmd = Command::new(command);
        cmd.args(&config.args);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        {
            // Own process group so the server and its children can be killed together.
            cmd.process_group(0);
        }
        apply_env(&mut cmd, &config.env);

        let mut child = cmd.spawn().map_err(|err| {
            McpError::Transport(format!("failed to spawn MCP server `{name}` (`{command}`): {err}"))
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpError::Transport(format!("MCP server `{name}`: stdin pipe unavailable")))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpError::Transport(format!("MCP server `{name}`: stdout pipe unavailable")))?;

        let stderr_tail = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(stderr) = child.stderr.take() {
            let tail = Arc::clone(&stderr_tail);
            let server = name.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(server = %server, "mcp stderr: {line}");
                    let mut guard = tail.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if guard.len() >= STDERR_TAIL_LINES {
                        guard.pop_front();
                    }
                    guard.push_back(line);
                }
            });
        }

        Ok(Self {
            server_name: name,
            conn: AsyncMutex::new(StdioConnection {
                child,
                stdin,
                stdout: BufReader::new(stdout),
                next_id: 1,
                stderr_tail,
            }),
        })
    }

    /// Name of the server (for logs / errors).
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
}

/// Give the child a clean environment: inherit the parent variables minus sensitive ones
/// (`KEY` / `SECRET` / `TOKEN` in the name), then apply the explicit `config.env` entries.
fn apply_env(cmd: &mut Command, extra: &HashMap<String, String>) {
    cmd.env_clear();
    for (name, value) in std::env::vars_os() {
        if name.to_str().is_some_and(is_sensitive_env_var) {
            continue;
        }
        cmd.env(name, value);
    }
    for (name, value) in extra {
        cmd.env(name, value);
    }
}

impl StdioConnection {
    async fn write_message(&mut self, message: &Value, server: &str) -> Result<(), McpError> {
        let mut line = serde_json::to_string(message)
            .map_err(|err| McpError::Protocol(format!("failed to encode MCP message: {err}")))?;
        line.push('\n');
        if let Err(err) = self.stdin.write_all(line.as_bytes()).await {
            return Err(self.write_error(server, &err.to_string()).await);
        }
        if let Err(err) = self.stdin.flush().await {
            return Err(self.write_error(server, &err.to_string()).await);
        }
        Ok(())
    }

    async fn write_error(&mut self, server: &str, cause: &str) -> McpError {
        let mut message = format!("MCP server `{server}`: failed to write to stdin: {cause}");
        if let Some(detail) = self.exit_detail().await {
            message.push_str(&format!(" ({detail})"));
        }
        McpError::Transport(message)
    }

    /// Wait briefly for the process to exit and collect a short diagnostic (exit status and
    /// the last stderr lines).
    async fn exit_detail(&mut self) -> Option<String> {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            Ok(None) => match tokio::time::timeout(Duration::from_millis(200), self.child.wait()).await {
                Ok(Ok(status)) => Some(status.to_string()),
                _ => None,
            },
            Err(err) => Some(format!("unknown ({err})")),
        };
        if status.is_some() {
            // Give the stderr drain task a moment to consume the exited process's last lines.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let tail = {
            let guard = self.stderr_tail.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | ")
        };
        let mut parts = Vec::new();
        if let Some(status) = status {
            parts.push(format!("process exited: {status}"));
        }
        if !tail.is_empty() {
            parts.push(format!("stderr: {tail}"));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    async fn read_line(&mut self, server: &str) -> Result<String, McpError> {
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line).await.map_err(|err| {
            McpError::Transport(format!("MCP server `{server}`: failed to read stdout: {err}"))
        })?;
        if read == 0 {
            let mut message = format!("MCP server `{server}` closed stdout unexpectedly (EOF)");
            match self.exit_detail().await {
                Some(detail) => message.push_str(&format!(" ({detail})")),
                None => message.push_str("; process not responding"),
            }
            return Err(McpError::Transport(message));
        }
        Ok(line)
    }
}

#[async_trait]
impl McpTransport for StdioTransport {
    async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let mut conn = self.conn.lock().await;
        let id = conn.next_id;
        conn.next_id = conn.next_id.saturating_add(1);
        let mut message = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        conn.write_message(&message, &self.server_name).await?;

        loop {
            let line = conn.read_line(&self.server_name).await?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(trimmed).map_err(|err| {
                let preview: String = trimmed.chars().take(200).collect();
                McpError::Protocol(format!(
                    "MCP server `{}`: invalid JSON on stdout while waiting for `{method}` response: {err} (line: {preview:?})",
                    self.server_name
                ))
            })?;

            // Messages carrying `method` are server notifications or server→client requests;
            // this minimal client does not handle them, so they are skipped.
            if value.get("method").is_some() {
                let server_method = value
                    .get("method")
                    .and_then(|method| method.as_str())
                    .unwrap_or("?");
                tracing::debug!(
                    server = %self.server_name,
                    method = %server_method,
                    "ignoring MCP server message while waiting for a response"
                );
                continue;
            }
            if value.get("id") != Some(&json!(id)) {
                tracing::debug!(server = %self.server_name, id = ?value.get("id"), "ignoring unrelated MCP response");
                continue;
            }
            if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
                return Err(McpError::Rpc {
                    code: error.get("code").and_then(Value::as_i64).unwrap_or(-1),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                        .to_string(),
                    data: error.get("data").cloned().filter(|data| !data.is_null()),
                });
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        let mut conn = self.conn.lock().await;
        let mut message = json!({"jsonrpc": "2.0", "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        conn.write_message(&message, &self.server_name).await
    }

    async fn close(&self) -> Result<(), McpError> {
        let mut conn = self.conn.lock().await;
        crate::tools::bash::kill_process_tree(&mut conn.child);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------

/// MCP client with a completed handshake.
pub struct McpClient {
    transport: Arc<dyn McpTransport>,
    timeout_ms: u64,
    initialize: InitializeResult,
}

impl McpClient {
    /// Perform the MCP handshake on `transport`: the `initialize` request followed by the
    /// `notifications/initialized` notification.
    pub async fn connect(transport: Arc<dyn McpTransport>, timeout_ms: u64) -> Result<Self, McpError> {
        let mut client = Self { transport, timeout_ms, initialize: InitializeResult::default() };
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": MCP_CLIENT_NAME, "version": MCP_CLIENT_VERSION},
        });
        let result = client.request("initialize", Some(params)).await?;
        let initialize: InitializeResult = serde_json::from_value(result)
            .map_err(|err| McpError::Protocol(format!("invalid `initialize` result: {err}")))?;
        client.transport.notify("notifications/initialized", None).await?;
        client.initialize = initialize;
        Ok(client)
    }

    /// Spawn the configured stdio server and complete the handshake.
    pub async fn connect_stdio(config: &McpServerConfig, timeout_ms: u64) -> Result<Self, McpError> {
        let transport = StdioTransport::spawn(config)?;
        Self::connect(Arc::new(transport), timeout_ms).await
    }

    /// Connect using the transport selected by `config` (stdio `command` or HTTP `url`).
    pub async fn connect_config(config: &McpServerConfig, timeout_ms: u64) -> Result<Self, McpError> {
        match config.transport_kind().map_err(McpError::Transport)? {
            McpTransportKind::Stdio => Self::connect_stdio(config, timeout_ms).await,
            McpTransportKind::Http => Self::connect_http(config, timeout_ms).await,
        }
    }

    /// Connect to a Streamable HTTP MCP endpoint and complete the handshake. Starts a
    /// best-effort background `GET` SSE notification listener after `initialize` succeeds.
    pub async fn connect_http(config: &McpServerConfig, timeout_ms: u64) -> Result<Self, McpError> {
        if !config.is_http() {
            return Err(McpError::Transport(format!(
                "MCP server `{}` does not configure an HTTP transport: {}",
                config.display_name(),
                config.transport_kind().err().unwrap_or_else(|| "stdio config".to_string())
            )));
        }
        let transport = Arc::new(HttpTransport::new(config, timeout_ms)?);
        let client = Self::connect(Arc::clone(&transport) as Arc<dyn McpTransport>, timeout_ms).await?;
        transport.spawn_notification_listener();
        Ok(client)
    }

    /// Close the underlying transport (terminate child process or stop HTTP streams).
    pub async fn close(&self) {
        let _ = self.transport.close().await;
    }

    /// Shared `notifications/tools/list_changed` version counter (HTTP transports only).
    pub fn tools_list_version(&self) -> Option<Arc<AtomicU64>> {
        self.transport.tools_list_version()
    }

    /// Current `notifications/tools/list_changed` counter value (`0` for stdio).
    pub fn tools_list_version_now(&self) -> u64 {
        self.tools_list_version().map(|counter| counter.load(Ordering::SeqCst)).unwrap_or(0)
    }

    /// Result of the `initialize` request.
    pub fn initialize_result(&self) -> &InitializeResult {
        &self.initialize
    }

    /// `serverInfo` reported by the server.
    pub fn server_info(&self) -> Option<&ServerInfo> {
        self.initialize.server_info.as_ref()
    }

    /// `capabilities` reported by the server.
    pub fn capabilities(&self) -> &Value {
        &self.initialize.capabilities
    }

    /// Server-provided usage instructions (for the system prompt).
    pub fn instructions(&self) -> Option<&str> {
        self.initialize.instructions.as_deref()
    }

    /// Protocol version reported by the server.
    pub fn protocol_version(&self) -> Option<&str> {
        self.initialize.protocol_version.as_deref()
    }

    /// Per-request timeout (ms; `0` = no timeout).
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// Send a raw JSON-RPC request, bounded by the configured timeout.
    pub async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let timeout_ms = self.timeout_ms;
        let future = self.transport.request(method, params);
        if timeout_ms == 0 {
            return future.await;
        }
        match tokio::time::timeout(Duration::from_millis(timeout_ms), future).await {
            Ok(result) => result,
            Err(_) => Err(McpError::Timeout { method: method.to_string(), timeout_ms }),
        }
    }

    /// Send a raw JSON-RPC notification.
    pub async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        self.transport.notify(method, params).await
    }

    /// Fetch the server's tools (`tools/list`, following `nextCursor` pagination). A server
    /// that does not support tools (`-32601 Method not found`) yields an empty list.
    pub async fn list_tools(&self) -> Result<Vec<McpToolDef>, McpError> {
        #[derive(Debug, Default, Deserialize)]
        #[serde(default)]
        struct Page {
            tools: Vec<McpToolDef>,
            #[serde(rename = "nextCursor")]
            next_cursor: Option<String>,
        }

        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for page_index in 0..MAX_LIST_PAGES {
            let params = cursor.as_ref().map(|cursor| json!({ "cursor": cursor }));
            let result = match self.request("tools/list", params).await {
                Ok(result) => result,
                Err(McpError::Rpc { code: -32601, .. }) if page_index == 0 => return Ok(Vec::new()),
                Err(err) => return Err(err),
            };
            let page: Page = serde_json::from_value(result)
                .map_err(|err| McpError::Protocol(format!("invalid `tools/list` result: {err}")))?;
            all.extend(page.tools);
            match page.next_cursor.filter(|cursor| !cursor.is_empty()) {
                Some(next) => cursor = Some(next),
                None => return Ok(all),
            }
        }
        Err(McpError::Protocol(format!("`tools/list` pagination exceeded {MAX_LIST_PAGES} pages")))
    }

    /// Call one MCP tool (`tools/call`).
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<McpCallToolResult, McpError> {
        let arguments = if arguments.is_null() { json!({}) } else { arguments };
        let result = self
            .request("tools/call", Some(json!({ "name": name, "arguments": arguments })))
            .await?;
        serde_json::from_value(result)
            .map_err(|err| McpError::Protocol(format!("invalid `tools/call` result for `{name}`: {err}")))
    }

    /// List the server's resources (`resources/list`, with pagination). A server without
    /// resources (`-32601 Method not found`) yields an empty list.
    pub async fn list_resources(&self) -> Result<Vec<McpResource>, McpError> {
        #[derive(Debug, Default, Deserialize)]
        #[serde(default)]
        struct Page {
            resources: Vec<McpResource>,
            #[serde(rename = "nextCursor")]
            next_cursor: Option<String>,
        }

        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for page_index in 0..MAX_LIST_PAGES {
            let params = cursor.as_ref().map(|cursor| json!({ "cursor": cursor }));
            let result = match self.request("resources/list", params).await {
                Ok(result) => result,
                Err(McpError::Rpc { code: -32601, .. }) if page_index == 0 => return Ok(Vec::new()),
                Err(err) => return Err(err),
            };
            let page: Page = serde_json::from_value(result)
                .map_err(|err| McpError::Protocol(format!("invalid `resources/list` result: {err}")))?;
            all.extend(page.resources);
            match page.next_cursor.filter(|cursor| !cursor.is_empty()) {
                Some(next) => cursor = Some(next),
                None => return Ok(all),
            }
        }
        Err(McpError::Protocol(format!("`resources/list` pagination exceeded {MAX_LIST_PAGES} pages")))
    }

    /// Read one resource by URI (`resources/read`).
    pub async fn read_resource(&self, uri: &str) -> Result<McpReadResourceResult, McpError> {
        let result = self.request("resources/read", Some(json!({ "uri": uri }))).await?;
        serde_json::from_value(result)
            .map_err(|err| McpError::Protocol(format!("invalid `resources/read` result for `{uri}`: {err}")))
    }

    /// List the server's prompts (`prompts/list`, with pagination). A server without prompt
    /// support (`-32601 Method not found`) yields an empty list.
    pub async fn list_prompts(&self) -> Result<Vec<PromptDef>, McpError> {
        #[derive(Debug, Default, Deserialize)]
        #[serde(default)]
        struct Page {
            prompts: Vec<PromptDef>,
            #[serde(rename = "nextCursor")]
            next_cursor: Option<String>,
        }

        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for page_index in 0..MAX_LIST_PAGES {
            let params = cursor.as_ref().map(|cursor| json!({ "cursor": cursor }));
            let result = match self.request("prompts/list", params).await {
                Ok(result) => result,
                Err(McpError::Rpc { code: -32601, .. }) if page_index == 0 => return Ok(Vec::new()),
                Err(err) => return Err(err),
            };
            let page: Page = serde_json::from_value(result)
                .map_err(|err| McpError::Protocol(format!("invalid `prompts/list` result: {err}")))?;
            all.extend(page.prompts);
            match page.next_cursor.filter(|cursor| !cursor.is_empty()) {
                Some(next) => cursor = Some(next),
                None => return Ok(all),
            }
        }
        Err(McpError::Protocol(format!("`prompts/list` pagination exceeded {MAX_LIST_PAGES} pages")))
    }

    /// Fetch a rendered MCP prompt (`prompts/get`) with string arguments.
    pub async fn get_prompt(
        &self,
        name: &str,
        arguments: HashMap<String, String>,
    ) -> Result<McpGetPromptResult, McpError> {
        let result = self
            .request("prompts/get", Some(json!({ "name": name, "arguments": arguments })))
            .await?;
        serde_json::from_value(result)
            .map_err(|err| McpError::Protocol(format!("invalid `prompts/get` result for `{name}`: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// In-memory transport: records requests/notifications and answers through a closure.
    struct FakeTransport {
        log: Mutex<Vec<(String, Option<Value>)>>,
        handler: Box<dyn Fn(&str, Option<&Value>) -> Result<Value, McpError> + Send + Sync>,
    }

    impl FakeTransport {
        fn new(
            handler: impl Fn(&str, Option<&Value>) -> Result<Value, McpError> + Send + Sync + 'static,
        ) -> Arc<Self> {
            Arc::new(Self { log: Mutex::new(Vec::new()), handler: Box::new(handler) })
        }

        fn log(&self) -> Vec<(String, Option<Value>)> {
            self.log.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl McpTransport for FakeTransport {
        async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
            self.log.lock().unwrap().push((format!("request:{method}"), params.clone()));
            (self.handler)(method, params.as_ref())
        }

        async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
            self.log.lock().unwrap().push((format!("notify:{method}"), params));
            Ok(())
        }
    }

    fn initialize_result() -> Value {
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "fake-server", "version": "0.1"},
            "instructions": "Fake instructions."
        })
    }

    #[tokio::test]
    async fn initialize_handshake_sends_initialized_notification_and_exposes_server_info() {
        let fake = FakeTransport::new(|method, _params| match method {
            "initialize" => Ok(initialize_result()),
            other => Err(McpError::Rpc { code: -32601, message: format!("unknown {other}"), data: None }),
        });
        let client = McpClient::connect(fake.clone(), 1_000).await.unwrap();

        let log = fake.log();
        assert_eq!(log.len(), 2, "initialize request + initialized notification: {log:?}");
        assert_eq!(log[0].0, "request:initialize");
        assert_eq!(log[1].0, "notify:notifications/initialized");
        let params = log[0].1.clone().expect("initialize params");
        assert_eq!(params["protocolVersion"], "2025-06-18");
        assert_eq!(params["clientInfo"]["name"], "oxsy-agent");
        assert_eq!(params["clientInfo"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(params["capabilities"], json!({}));

        assert_eq!(client.server_info().unwrap().name, "fake-server");
        assert_eq!(client.server_info().unwrap().version.as_deref(), Some("0.1"));
        assert_eq!(client.protocol_version(), Some("2025-06-18"));
        assert_eq!(client.capabilities()["tools"], json!({}));
        assert_eq!(client.instructions(), Some("Fake instructions."));
        assert_eq!(client.initialize_result().server_info.as_ref().unwrap().name, "fake-server");
    }

    #[tokio::test]
    async fn list_tools_paginates_and_call_tool_sends_name_and_arguments() {
        let fake = FakeTransport::new(|method, params| match method {
            "initialize" => Ok(initialize_result()),
            "tools/list" => {
                let cursor = params.and_then(|p| p.get("cursor")).and_then(Value::as_str);
                match cursor {
                    None => Ok(json!({
                        "tools": [{
                            "name": "first",
                            "description": "First tool",
                            "inputSchema": {"type": "object", "properties": {"x": {"type": "number"}}}
                        }],
                        "nextCursor": "page-2"
                    })),
                    Some("page-2") => Ok(json!({
                        "tools": [{
                            "name": "second",
                            "inputSchema": {"type": "object"},
                            "annotations": {"readOnlyHint": true},
                            "_meta": {"anthropic/alwaysLoad": true}
                        }]
                    })),
                    Some(other) => Err(McpError::Protocol(format!("unexpected cursor {other}"))),
                }
            }
            "tools/call" => Ok(json!({
                "content": [{"type": "text", "text": "called ok"}],
                "isError": true
            })),
            other => Err(McpError::Rpc { code: -32601, message: format!("unknown {other}"), data: None }),
        });
        let client = McpClient::connect(fake.clone(), 1_000).await.unwrap();

        let tools = client.list_tools().await.unwrap();
        assert_eq!(tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), vec!["first", "second"]);
        assert_eq!(tools[0].description.as_deref(), Some("First tool"));
        assert_eq!(tools[0].input_schema.as_ref().unwrap()["properties"]["x"]["type"], "number");
        assert_eq!(tools[1].annotations.as_ref().unwrap().read_only_hint, Some(true));
        assert_eq!(tools[1].meta.as_ref().unwrap()["anthropic/alwaysLoad"], true);
        assert_eq!(tools[1].description, None);

        let result = client.call_tool("first", json!({"x": 1})).await.unwrap();
        assert!(result.is_error);
        assert_eq!(result.content.len(), 1);
        assert_eq!(result.content[0]["text"], "called ok");

        let call_params = fake
            .log()
            .into_iter()
            .find(|(kind, _)| kind == "request:tools/call")
            .and_then(|(_, params)| params)
            .expect("tools/call params recorded");
        assert_eq!(call_params["name"], "first");
        assert_eq!(call_params["arguments"], json!({"x": 1}));
    }

    #[tokio::test]
    async fn list_tools_and_resources_treat_method_not_found_as_empty() {
        let fake = FakeTransport::new(|method, _params| match method {
            "initialize" => Ok(initialize_result()),
            other => Err(McpError::Rpc { code: -32601, message: format!("Method not found: {other}"), data: None }),
        });
        let client = McpClient::connect(fake, 1_000).await.unwrap();
        assert!(client.list_tools().await.unwrap().is_empty());
        assert!(client.list_resources().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rpc_error_is_surfaced_with_code_message_and_data() {
        let fake = FakeTransport::new(|method, _params| match method {
            "initialize" => Ok(initialize_result()),
            "resources/read" => Err(McpError::Rpc {
                code: -32602,
                message: "bad uri".into(),
                data: Some(json!({"uri": "nope"})),
            }),
            other => Err(McpError::Rpc { code: -32601, message: format!("unknown {other}"), data: None }),
        });
        let client = McpClient::connect(fake, 1_000).await.unwrap();
        let err = client.read_resource("nope").await.unwrap_err();
        assert_eq!(
            err,
            McpError::Rpc {
                code: -32602,
                message: "bad uri".into(),
                data: Some(json!({"uri": "nope"})),
            }
        );
        let message = err.to_string();
        assert!(message.contains("JSON-RPC error -32602: bad uri"), "{message}");
        assert!(message.contains("nope"), "{message}");
    }

    #[tokio::test]
    async fn request_times_out_after_the_configured_limit() {
        struct SlowTransport;

        #[async_trait]
        impl McpTransport for SlowTransport {
            async fn request(&self, _method: &str, _params: Option<Value>) -> Result<Value, McpError> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(json!({}))
            }
            async fn notify(&self, _method: &str, _params: Option<Value>) -> Result<(), McpError> {
                Ok(())
            }
        }

        let started = Instant::now();
        let err = McpClient::connect(Arc::new(SlowTransport), 40).await.err().expect("must time out");
        assert_eq!(err, McpError::Timeout { method: "initialize".into(), timeout_ms: 40 });
        assert!(err.to_string().contains("timed out after 40 ms"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2), "timeout must fire quickly");
    }

    #[tokio::test]
    async fn resources_list_and_read_round_trip() {
        let fake = FakeTransport::new(|method, params| match method {
            "initialize" => Ok(initialize_result()),
            "resources/list" => Ok(json!({
                "resources": [{"uri": "file:///a.txt", "name": "a", "description": "A file", "mimeType": "text/plain"}]
            })),
            "resources/read" => {
                let uri = params.and_then(|p| p.get("uri")).and_then(Value::as_str).unwrap_or("");
                Ok(json!({"contents": [{"uri": uri, "mimeType": "text/plain", "text": "hello"}]}))
            }
            other => Err(McpError::Rpc { code: -32601, message: format!("unknown {other}"), data: None }),
        });
        let client = McpClient::connect(fake, 1_000).await.unwrap();

        let resources = client.list_resources().await.unwrap();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].uri, "file:///a.txt");
        assert_eq!(resources[0].name.as_deref(), Some("a"));
        assert_eq!(resources[0].mime_type.as_deref(), Some("text/plain"));

        let read = client.read_resource("file:///a.txt").await.unwrap();
        assert_eq!(read.contents.len(), 1);
        assert_eq!(read.contents[0]["text"], "hello");
    }

    #[tokio::test]
    async fn connect_stdio_rejects_url_transport_and_missing_command() {
        let remote = McpServerConfig {
            name: "remote".into(),
            url: Some("https://example.invalid/mcp".into()),
            ..McpServerConfig::default()
        };
        let err = McpClient::connect_stdio(&remote, 100).await.err().unwrap();
        assert!(matches!(err, McpError::Unsupported(_)), "{err:?}");
        assert!(err.to_string().contains("stdio"), "{err}");

        let empty = McpServerConfig { name: "empty".into(), ..McpServerConfig::default() };
        let err = McpClient::connect_stdio(&empty, 100).await.err().unwrap();
        assert!(matches!(err, McpError::Transport(_)), "{err:?}");
        assert!(err.to_string().contains("missing `command`"), "{err}");
    }
}
