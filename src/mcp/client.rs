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
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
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
/// Maximum bytes read for one stderr line from an MCP stdio server (64 KiB). Longer lines are
/// truncated and the remainder is discarded so a runaway server cannot exhaust client memory.
const MAX_MCP_STDERR_LINE_BYTES: usize = 64 * 1024;
/// Maximum bytes of the joined stderr tail included in diagnostics/error messages.
const MAX_MCP_STDERR_DETAIL_BYTES: usize = 2 * 1024;
/// Maximum characters of a stderr line emitted to `tracing::debug!`.
const MAX_MCP_STDERR_LOG_CHARS: usize = 512;
/// Maximum size of one JSON-RPC line/message read from an MCP stdio server (8 MiB). A
/// runaway or malicious server cannot exhaust client memory with an unbounded line.
pub const MAX_MCP_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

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

    /// Reset an in-flight transport after a client-side timeout/cancel so late responses
    /// cannot pollute the next request. The stdio transport kills its child process (the
    /// caller must reconnect); HTTP transports rely on their per-request cancellation.
    async fn reset(&self) -> Result<(), McpError> {
        Ok(())
    }

    /// Shared counter incremented on `notifications/tools/list_changed` (HTTP transports).
    fn tools_list_version(&self) -> Option<Arc<AtomicU64>> {
        None
    }

    /// Shared counter incremented on `notifications/prompts/list_changed` (HTTP transports).
    fn prompts_list_version(&self) -> Option<Arc<AtomicU64>> {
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
    /// Set after a timeout/reset killed the child; subsequent requests fail fast instead of
    /// reading stale responses from the dead pipe.
    dead: bool,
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
        if let Some(cwd) = config.cwd.as_deref().map(str::trim).filter(|cwd| !cwd.is_empty()) {
            cmd.current_dir(cwd);
        }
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
                let mut reader = BufReader::new(stderr);
                while let Some((line, truncated)) =
                    read_stderr_line_bounded(&mut reader, MAX_MCP_STDERR_LINE_BYTES).await
                {
                    let preview = truncate_chars(&line, MAX_MCP_STDERR_LOG_CHARS);
                    tracing::debug!(server = %server, truncated, "mcp stderr: {preview}");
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
                dead: false,
            }),
        })
    }

    /// Name of the server (for logs / errors).
    pub fn server_name(&self) -> &str {
        &self.server_name
    }
}

/// Minimal environment inherited by stdio MCP servers. Everything else from the parent
/// process is dropped; servers needing additional variables must declare them in
/// `mcp_servers.<name>.env` (which is applied after this whitelist and is never filtered).
fn mcp_env_allowed(name: &str) -> bool {
    const ALLOWED: &[&str] = &[
        // Cross-platform essentials
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TZ",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        // Windows process/runtime essentials
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "USERNAME",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
    ];
    ALLOWED.iter().any(|allowed| allowed.eq_ignore_ascii_case(name))
}

/// Give the child a minimal environment: only the whitelisted runtime variables above are
/// inherited (never API keys, tokens, passwords, database URLs or other parent secrets),
/// then the explicit `config.env` entries are applied verbatim.
fn apply_env(cmd: &mut Command, extra: &HashMap<String, String>) {
    cmd.env_clear();
    for (name, value) in std::env::vars_os() {
        if !name.to_str().is_some_and(mcp_env_allowed) {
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
            let joined = guard
                .iter()
                .rev()
                .take(3)
                .rev()
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ");
            truncate_utf8_tail(&joined, MAX_MCP_STDERR_DETAIL_BYTES)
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
        match read_line_bounded(&mut self.stdout, MAX_MCP_MESSAGE_BYTES, server).await {
            Ok(Some(line)) => Ok(line),
            Ok(None) => {
                let mut message = format!("MCP server `{server}` closed stdout unexpectedly (EOF)");
                match self.exit_detail().await {
                    Some(detail) => message.push_str(&format!(" ({detail})")),
                    None => message.push_str("; process not responding"),
                }
                Err(McpError::Transport(message))
            }
            Err(err) => Err(err),
        }
    }
}

/// Read one newline-terminated stderr line with a hard byte cap. Bytes beyond `max_bytes`
/// are discarded until the line ends; the returned flag says whether the line was truncated.
/// Returns `None` at EOF/read error before any byte was read.
async fn read_stderr_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Option<(String, bool)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut saw_bytes = false;
    loop {
        let available = match reader.fill_buf().await {
            Ok(chunk) => chunk,
            Err(_) => break,
        };
        if available.is_empty() {
            break;
        }
        saw_bytes = true;
        let (consume, done) = match available.iter().position(|&b| b == b'\n') {
            Some(index) => (index + 1, true),
            None => (available.len(), false),
        };
        let room = max_bytes.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&available[..consume.min(room)]);
        }
        if consume > room {
            truncated = true;
        }
        reader.consume(consume);
        if done {
            break;
        }
    }
    if !saw_bytes {
        return None;
    }
    let mut text = String::from_utf8_lossy(&buf)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    if truncated {
        text.push_str("…[truncated]");
    }
    Some((text, truncated))
}

/// Truncate `text` to at most `max_chars` characters, appending an ellipsis when cut.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Keep the newest tail of `text` within `max_bytes` bytes (UTF-8 safe), prefixing an ellipsis
/// when truncated.
fn truncate_utf8_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &text[start..])
}

/// Read one newline-terminated UTF-8 line with a hard byte cap. Returns `Ok(None)` on EOF
/// before any byte was read; a partial trailing line at EOF is returned as a line.
async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    server: &str,
) -> Result<Option<String>, McpError> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|err| {
            McpError::Transport(format!("MCP server `{server}`: failed to read stdout: {err}"))
        })?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (consume, done) = match available.iter().position(|&b| b == b'\n') {
            Some(index) => (index + 1, true),
            None => (available.len(), false),
        };
        if buf.len().saturating_add(consume) > max_bytes {
            return Err(McpError::Protocol(format!(
                "MCP server `{server}` sent a message exceeding the {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&available[..consume]);
        reader.consume(consume);
        if done {
            break;
        }
    }
    String::from_utf8(buf).map(Some).map_err(|err| {
        McpError::Protocol(format!("MCP server `{server}` sent invalid UTF-8 on stdout: {err}"))
    })
}

#[async_trait]
impl McpTransport for StdioTransport {
    async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let mut conn = self.conn.lock().await;
        if conn.dead {
            return Err(McpError::Transport(format!(
                "MCP server `{}` connection was reset after a timeout; reconnect required",
                self.server_name
            )));
        }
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
        if conn.dead {
            return Err(McpError::Transport(format!(
                "MCP server `{}` connection was reset after a timeout; reconnect required",
                self.server_name
            )));
        }
        let mut message = json!({"jsonrpc": "2.0", "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        conn.write_message(&message, &self.server_name).await
    }

    async fn close(&self) -> Result<(), McpError> {
        let mut conn = self.conn.lock().await;
        conn.dead = true;
        crate::tools::bash::kill_process_tree(&mut conn.child);
        Ok(())
    }

    async fn reset(&self) -> Result<(), McpError> {
        let mut conn = self.conn.lock().await;
        if !conn.dead {
            conn.dead = true;
            crate::tools::bash::kill_process_tree(&mut conn.child);
        }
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
        client.notify("notifications/initialized", None).await?;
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

    /// Current `notifications/prompts/list_changed` counter value (`0` for stdio).
    pub fn prompts_list_version_now(&self) -> u64 {
        self.transport
            .prompts_list_version()
            .map(|counter| counter.load(Ordering::SeqCst))
            .unwrap_or(0)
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

    /// Send a raw JSON-RPC request, bounded by the configured timeout. On timeout the
    /// transport is reset so a late response cannot pollute the next request.
    pub async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let timeout_ms = self.timeout_ms;
        let future = self.transport.request(method, params);
        if timeout_ms == 0 {
            return future.await;
        }
        match tokio::time::timeout(Duration::from_millis(timeout_ms), future).await {
            Ok(result) => result,
            Err(_) => {
                let _ = self.transport.reset().await;
                Err(McpError::Timeout { method: method.to_string(), timeout_ms })
            }
        }
    }

    /// Send a raw JSON-RPC notification, bounded by the configured timeout (a child whose
    /// stdin pipe is full must never deadlock the connection).
    pub async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        let timeout_ms = self.timeout_ms;
        let future = self.transport.notify(method, params);
        if timeout_ms == 0 {
            return future.await;
        }
        match tokio::time::timeout(Duration::from_millis(timeout_ms), future).await {
            Ok(result) => result,
            Err(_) => {
                let _ = self.transport.reset().await;
                Err(McpError::Timeout { method: method.to_string(), timeout_ms })
            }
        }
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
    async fn notify_times_out_and_resets_the_transport() {
        struct SlowNotify {
            reset: Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait]
        impl McpTransport for SlowNotify {
            async fn request(&self, _method: &str, _params: Option<Value>) -> Result<Value, McpError> {
                Ok(json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "slow-notify", "version": "1"}
                }))
            }
            async fn notify(&self, _method: &str, _params: Option<Value>) -> Result<(), McpError> {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            }
            async fn reset(&self) -> Result<(), McpError> {
                self.reset.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = Instant::now();
        let err = McpClient::connect(Arc::new(SlowNotify { reset: Arc::clone(&reset) }), 40)
            .await
            .err()
            .expect("notify must time out");
        assert!(
            matches!(&err, McpError::Timeout { method, timeout_ms: 40 } if method == "notifications/initialized"),
            "{err:?}"
        );
        assert!(reset.load(Ordering::SeqCst), "transport must be reset after notify timeout");
        assert!(started.elapsed() < Duration::from_secs(2));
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

    #[tokio::test]
    async fn bounded_line_reader_enforces_byte_limit_and_handles_eof() {
        let mut reader = BufReader::new(&b"short\nnext"[..]);
        assert_eq!(
            read_line_bounded(&mut reader, 64, "srv").await.unwrap().as_deref(),
            Some("short\n")
        );
        assert_eq!(
            read_line_bounded(&mut reader, 64, "srv").await.unwrap().as_deref(),
            Some("next")
        );
        assert_eq!(read_line_bounded(&mut reader, 64, "srv").await.unwrap(), None);

        let mut huge = BufReader::new(&b"0123456789abcdef\n"[..]);
        let err = read_line_bounded(&mut huge, 8, "srv").await.unwrap_err();
        assert!(matches!(err, McpError::Protocol(_)), "{err:?}");
        assert!(err.to_string().contains("byte limit"), "{err}");

        let mut invalid = BufReader::new(&[0xffu8, b'\n'][..]);
        let err = read_line_bounded(&mut invalid, 64, "srv").await.unwrap_err();
        assert!(matches!(err, McpError::Protocol(_)), "{err:?}");
    }

    #[tokio::test]
    async fn stderr_line_reader_caps_length_and_skips_oversized_remainder() {
        let input = format!("{}\nsecond line\n", "x".repeat(200_000));
        let mut reader = BufReader::new(input.as_bytes());
        let (line, truncated) = read_stderr_line_bounded(&mut reader, 64).await.expect("first line");
        assert!(truncated);
        assert!(line.ends_with("…[truncated]"), "{line:?}");
        assert!(line.len() <= 64 + "…[truncated]".len());
        let (next, next_truncated) =
            read_stderr_line_bounded(&mut reader, 64).await.expect("second line");
        assert!(!next_truncated);
        assert_eq!(next, "second line");
        assert!(read_stderr_line_bounded(&mut reader, 64).await.is_none());
    }

    #[tokio::test]
    async fn stderr_reader_bounds_huge_line_without_newline_and_preview_is_capped() {
        let huge = vec![b'a'; 1_000_000];
        let mut reader = BufReader::new(&huge[..]);
        let (line, truncated) = read_stderr_line_bounded(&mut reader, MAX_MCP_STDERR_LINE_BYTES)
            .await
            .expect("bounded line");
        assert!(truncated);
        assert!(line.len() <= MAX_MCP_STDERR_LINE_BYTES + "…[truncated]".len());
        assert!(read_stderr_line_bounded(&mut reader, MAX_MCP_STDERR_LINE_BYTES).await.is_none());

        let preview = truncate_chars(&line, MAX_MCP_STDERR_LOG_CHARS);
        assert_eq!(preview.chars().count(), MAX_MCP_STDERR_LOG_CHARS + 1);
        let detail = truncate_utf8_tail(&format!("{line} | {line} | {line}"), MAX_MCP_STDERR_DETAIL_BYTES);
        assert!(detail.starts_with('…'));
        assert!(detail.len() <= MAX_MCP_STDERR_DETAIL_BYTES + '…'.len_utf8());
    }

    #[test]
    fn mcp_stdio_env_whitelist_excludes_secrets() {
        for allowed in ["PATH", "HOME", "LANG", "SystemRoot", "APPDATA"] {
            assert!(mcp_env_allowed(allowed), "{allowed} should be inherited");
        }
        for blocked in [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "DATABASE_URL",
            "REDIS_URL",
            "MYSQL_PWD",
            "PGPASSWORD",
            "MY_PASSWORD",
            "AUTH_TOKEN",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "HTTP_PROXY",
            "OXSY_TEST_SECRET_X",
        ] {
            assert!(!mcp_env_allowed(blocked), "{blocked} must not be inherited by MCP stdio");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_stdio_env_applies_minimal_whitelist_and_explicit_env() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: unique test-only names guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("OXSY_TEST_MCP_LEAK_PASSWORD", "should-not-leak");
        }
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                // SAFETY: see above.
                unsafe { std::env::remove_var("OXSY_TEST_MCP_LEAK_PASSWORD") };
            }
        }
        let _guard = Guard;

        let mut cmd = Command::new("sh");
        cmd.args(["-c", "env"]);
        let extra = HashMap::from([("EXPLICIT_MCP_TOKEN".to_string(), "explicit-ok".to_string())]);
        apply_env(&mut cmd, &extra);
        let output = cmd.output().await.unwrap();
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("EXPLICIT_MCP_TOKEN=explicit-ok"), "{text}");
        assert!(text.contains("PATH="), "PATH must be inherited: {text}");
        assert!(!text.contains("should-not-leak"), "secret leaked: {text}");
        assert!(!text.contains("OXSY_TEST_MCP_LEAK_PASSWORD="), "{text}");
        for line in text.lines() {
            let name = line.split('=').next().unwrap_or("");
            assert!(
                mcp_env_allowed(name) || name == "EXPLICIT_MCP_TOKEN" || name == "PWD" || name == "SHLVL" || name == "_",
                "unexpected inherited env var: {name}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdio_timeout_resets_connection_and_rejects_stale_pipeline() {
        if std::process::Command::new("python3")
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            eprintln!("skipping stdio timeout test: python3 is not available");
            return;
        }
        let dir = std::env::temp_dir().join(format!("oxsy-mcp-timeout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("slow_server.py");
        std::fs::write(
            &script,
            r#"import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "slow", "version": "1"}}}), flush=True)
    elif method == "tools/list":
        time.sleep(5)
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": []}}), flush=True)
"#,
        )
        .unwrap();
        let cfg = McpServerConfig::stdio("slow", "python3", vec![script.display().to_string()]);
        let mut client = McpClient::connect_stdio(&cfg, 2_000).await.unwrap();
        client.timeout_ms = 150;

        let started = std::time::Instant::now();
        let err = client.list_tools().await.unwrap_err();
        assert!(matches!(err, McpError::Timeout { .. }), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(2), "timeout must fire promptly");

        // The timed-out transport was reset: the next request fails fast instead of reading
        // the late response or blocking on the old child.
        let started = std::time::Instant::now();
        let err = client.list_tools().await.unwrap_err();
        assert!(matches!(err, McpError::Transport(_)), "{err:?}");
        assert!(err.to_string().contains("reset after a timeout"), "{err}");
        assert!(started.elapsed() < Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
