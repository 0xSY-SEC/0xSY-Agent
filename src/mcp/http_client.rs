//! MCP Streamable HTTP transport (design doc §14.5; MCP spec 2025-03-26 / 2024-11-05).
//!
//! [`HttpTransport`] speaks JSON-RPC 2.0 to a single MCP HTTP endpoint:
//!
//! * Every request/notification is `POST <url>` with `Content-Type: application/json`,
//!   `Accept: application/json, text/event-stream`, the configured (env-expanded) headers,
//!   `Mcp-Session-Id` (once the server supplied `mcp-session-id` in an `initialize` response)
//!   and `MCP-Protocol-Version` (once negotiated by `initialize`).
//! * `application/json` responses are parsed as a JSON-RPC message (object or batch array);
//!   `text/event-stream` responses are read incrementally with `resp.chunk()` and split into
//!   SSE events on blank lines until the response matching the request `id` arrives. Server
//!   notifications are skipped; `notifications/tools/list_changed` increments the shared
//!   [`HttpTransport::tools_list_version`] counter. `202 Accepted` / empty bodies yield
//!   `Value::Null`.
//! * Non-2xx responses fail with status + first 300 chars of the body. `404` while a session
//!   id is active clears the session, re-runs `initialize` once and retries the request once.
//! * A best-effort background `GET <url>` (`Accept: text/event-stream`) task listens for
//!   server-initiated `notifications/tools/list_changed` notifications. Failure to open the
//!   GET stream (e.g. `405 Method Not Allowed`) is ignored and never affects tool calls.

use crate::mcp::client::{
    DEFAULT_REQUEST_TIMEOUT_MS, MCP_CLIENT_NAME, MCP_CLIENT_VERSION, MCP_PROTOCOL_VERSION,
    McpError, McpTransport,
};
use crate::mcp::config::McpServerConfig;
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

const HTTP_STATUS_PREVIEW_CHARS: usize = 300;
/// Idle wake-up interval of the background GET stream so it can notice `closed`.
const LISTENER_IDLE_TICK: Duration = Duration::from_secs(30);
/// Maximum redirect hops followed manually for one MCP HTTP request (each hop validated).
const MAX_MCP_REDIRECTS: usize = 10;
/// Maximum response/SSE body size accepted from an MCP HTTP server (16 MiB) so a hostile or
/// broken server cannot exhaust client memory.
pub const MAX_MCP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

enum PostOutcome {
    Value(Value),
    /// HTTP 400/401/404 received while sending a session id (session expired on the server).
    SessionExpired,
}

/// Streamable HTTP client transport. Usually wrapped in `McpClient` (see
/// [`crate::mcp::client::McpClient::connect_http`]); all JSON-RPC concurrency is serialized
/// per connection like the stdio transport, keeping session updates race-free.
pub struct HttpTransport {
    server_name: String,
    url: String,
    client: reqwest::Client,
    headers: HashMap<String, String>,
    timeout_ms: u64,
    next_id: AtomicU64,
    session_id: Mutex<Option<String>>,
    protocol_version: Mutex<Option<String>>,
    tools_list_version: Arc<AtomicU64>,
    prompts_list_version: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    io_lock: AsyncMutex<()>,
    listener_started: AtomicBool,
    listener_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Weak self handle so a re-initialized session can restart the background GET listener
    /// (the listener captures the session id, which changes after re-initialize).
    self_weak: Mutex<Option<Weak<HttpTransport>>>,
    /// Substrings that must never appear in error strings (tokens from header values).
    secrets: Vec<String>,
}

impl Drop for HttpTransport {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.listener_handle.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl HttpTransport {
    /// Build a Streamable HTTP transport from a server config (without connecting yet).
    /// Header values have `${ENV}` / `$ENV` expanded now (connection construction time).
    pub fn new(config: &McpServerConfig, timeout_ms: u64) -> Result<Self, McpError> {
        let name = config.display_name().to_string();
        let url = config
            .url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                McpError::Transport(format!(
                    "MCP server `{name}`: missing `url` (HTTP transport requires a url)"
                ))
            })?;
        let headers = config.expanded_headers();
        let mut secrets = Vec::new();
        for (key, value) in &config.headers {
            let lower = key.to_ascii_lowercase();
            if !(lower.contains("auth") || lower.contains("token") || lower.contains("key") || lower.contains("secret") || lower.contains("cookie")) {
                continue;
            }
            if let Some(expanded) = headers.get(key) {
                for candidate in [expanded.as_str(), expanded.trim_start_matches("Bearer ").trim()] {
                    if candidate.chars().count() >= 4 {
                        secrets.push(candidate.to_string());
                    }
                }
            }
            // Raw configured value too (in case it was literal rather than an env placeholder).
            if value.chars().count() >= 8 {
                secrets.push(value.clone());
            }
        }

        let client = reqwest::Client::builder()
            // Redirects are followed manually (one validated hop at a time) so cross-origin
            // hops can strip custom headers / Mcp-Session-Id and every target is checked
            // against the URL/SSRF policy before any request is sent.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| McpError::Transport(format!("failed to build HTTP client: {}", err.without_url())))?;

        Ok(Self {
            server_name: name,
            url: url.to_string(),
            client,
            headers,
            timeout_ms: if timeout_ms == 0 { DEFAULT_REQUEST_TIMEOUT_MS } else { timeout_ms },
            next_id: AtomicU64::new(1),
            session_id: Mutex::new(None),
            protocol_version: Mutex::new(None),
            tools_list_version: Arc::new(AtomicU64::new(0)),
            prompts_list_version: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
            io_lock: AsyncMutex::new(()),
            listener_started: AtomicBool::new(false),
            listener_handle: Mutex::new(None),
            self_weak: Mutex::new(None),
            secrets,
        })
    }

    /// Current session id assigned by the server, if any.
    pub fn session_id(&self) -> Option<String> {
        lock_std(&self.session_id).clone()
    }

    /// Shared `notifications/tools/list_changed` counter (exposed via `McpTransport`).
    pub fn list_changed_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.tools_list_version)
    }

    /// Shared `notifications/prompts/list_changed` counter.
    pub fn prompts_list_changed_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.prompts_list_version)
    }

    fn transport_err(&self, message: impl Into<String>) -> McpError {
        let mut msg = message.into();
        for secret in &self.secrets {
            if !secret.is_empty() {
                msg = msg.replace(secret.as_str(), "***");
            }
        }
        McpError::Transport(msg)
    }

    fn http_status_error(&self, method: &str, status: u16, body: &str) -> McpError {
        let preview: String = body.chars().take(HTTP_STATUS_PREVIEW_CHARS).collect();
        self.transport_err(format!(
            "MCP server `{}` HTTP {status} for `{method}` ({}): {preview}",
            self.server_name,
            redact_url(&self.url)
        ))
    }

    fn map_send_error(&self, method: &str, url: &Url, err: reqwest::Error) -> McpError {
        if err.is_timeout() {
            McpError::Timeout { method: method.to_string(), timeout_ms: self.timeout_ms }
        } else {
            self.transport_err(format!(
                "MCP server `{}` HTTP request `{method}` failed ({}): {}",
                self.server_name,
                redact_url(url.as_str()),
                err.without_url()
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_request(
        &self,
        method: reqwest::Method,
        url: &Url,
        custom_headers: &HashMap<String, String>,
        include_session: bool,
        include_protocol: bool,
        body: Option<&Value>,
        accept: &str,
    ) -> reqwest::RequestBuilder {
        let mut req = self.client.request(method, url.clone()).header("Accept", accept);
        if body.is_some() {
            req = req.header("Content-Type", "application/json");
        }
        for (key, value) in custom_headers {
            req = req.header(key.as_str(), value.as_str());
        }
        if include_session && let Some(session) = lock_std(&self.session_id).as_deref() {
            req = req.header("Mcp-Session-Id", session);
        }
        if include_protocol
            && let Some(version) = lock_std(&self.protocol_version).as_deref()
        {
            req = req.header("MCP-Protocol-Version", version);
        }
        let req = req.timeout(Duration::from_millis(self.timeout_ms));
        match body {
            Some(payload) => req.json(payload),
            None => req,
        }
    }

    /// Send `payload` as a JSON-RPC POST, following redirects manually one hop at a time:
    /// every target is validated by the URL/SSRF policy before it is contacted, and a
    /// cross-origin hop strips all configured custom headers (e.g. `X-Api-Key`,
    /// `Authorization`) plus `Mcp-Session-Id` and `MCP-Protocol-Version`.
    async fn send_post_following_redirects(
        &self,
        payload: &Value,
        rpc_method: &str,
    ) -> Result<reqwest::Response, McpError> {
        let initial = Url::parse(&self.url)
            .map_err(|err| self.transport_err(format!("invalid MCP URL: {err}")))?;
        let mut current = initial.clone();
        let mut http_method = reqwest::Method::POST;
        let mut body: Option<Value> = Some(payload.clone());
        let mut custom_headers = self.headers.clone();
        let mut include_session = true;
        let mut include_protocol = true;
        let mut redirects = 0usize;
        loop {
            let req = self.build_request(
                http_method.clone(),
                &current,
                &custom_headers,
                include_session,
                include_protocol,
                body.as_ref(),
                "application/json, text/event-stream",
            );
            let resp = req
                .send()
                .await
                .map_err(|err| self.map_send_error(rpc_method, &current, err))?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(next_raw) = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                if redirects >= MAX_MCP_REDIRECTS {
                    return Err(self.transport_err(format!(
                        "MCP server `{}` exceeded {MAX_MCP_REDIRECTS} redirects for `{rpc_method}` ({})",
                        self.server_name,
                        redact_url(current.as_str())
                    )));
                }
                let next = current.join(next_raw).map_err(|err| {
                    self.transport_err(format!(
                        "MCP server `{}` invalid redirect location for `{rpc_method}`: {err}",
                        self.server_name
                    ))
                })?;
                validate_mcp_redirect_target(&initial, &next).await.map_err(|reason| {
                    self.transport_err(format!(
                        "MCP server `{}` redirect blocked for `{rpc_method}`: {reason}",
                        self.server_name
                    ))
                })?;
                if !same_origin(&current, &next) {
                    // Never forward credentials, session ids or custom headers cross-origin.
                    custom_headers.clear();
                    include_session = false;
                    include_protocol = false;
                }
                // 303, and 301/302 after POST, switch to GET without a body (RFC 9110);
                // 307/308 preserve the POST body.
                if status == 303
                    || ((status == 301 || status == 302) && http_method == reqwest::Method::POST)
                {
                    http_method = reqwest::Method::GET;
                    body = None;
                }
                current = next;
                redirects += 1;
                continue;
            }
            return Ok(resp);
        }
    }

    /// Perform one POST for a JSON-RPC request; caller must hold `io_lock`.
    async fn post_rpc(&self, body: &Value, method: &str) -> Result<PostOutcome, McpError> {
        let expected_id = body.get("id").cloned();
        let sent_session = lock_std(&self.session_id).is_some();
        let mut resp = self.send_post_following_redirects(body, method).await?;

        if let Some(session) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *lock_std(&self.session_id) = Some(session.to_string());
        }

        let status = resp.status();
        if matches!(status.as_u16(), 400 | 401 | 404) && sent_session && method != "initialize" {
            // Session expired on the server (some gateways return 400/401 instead of 404):
            // signal caller to re-initialize and retry once.
            *lock_std(&self.session_id) = None;
            return Ok(PostOutcome::SessionExpired);
        }
        if !status.is_success() {
            let text = read_body_text(&mut resp, self.timeout_ms).await.unwrap_or_default();
            return Err(self.http_status_error(method, status.as_u16(), &text));
        }
        // `202 Accepted` (notifications / responses with no body).
        if status.as_u16() == 202 {
            return Ok(PostOutcome::Value(Value::Null));
        }

        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content_type.contains("text/event-stream") {
            let value = self
                .read_sse_response(&mut resp, expected_id.as_ref(), method)
                .await?;
            return Ok(PostOutcome::Value(value));
        }

        let bytes = read_body_bytes(&mut resp, self.timeout_ms)
            .await
            .map_err(|err| {
                self.transport_err(format!(
                    "MCP server `{}` read body failed: {err}",
                    self.server_name
                ))
            })?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(PostOutcome::Value(Value::Null));
        }

        if content_type.contains("application/json") || !content_type.contains("text/event-stream") {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => {
                    if let Some(result) = extract_json_rpc_result(
                        &self.tools_list_version,
                        &self.prompts_list_version,
                        &value,
                        expected_id.as_ref(),
                    )? {
                        return Ok(PostOutcome::Value(result));
                    }
                    return Ok(PostOutcome::Value(Value::Null));
                }
                Err(err) => {
                    if content_type.contains("application/json") {
                        return Err(self.transport_err(format!(
                            "MCP server `{}` invalid JSON response for `{method}`: {err}",
                            self.server_name
                        )));
                    }
                    // Unknown content-type with non-JSON body: fall through to SSE line scan.
                }
            }
        }

        let text = String::from_utf8_lossy(&bytes);
        let mut parser = SseParser::default();
        for line in text.lines() {
            if let Some(data) = parser.feed_line(line)
                && let Some(value) = parse_sse_payload(
                    &self.tools_list_version,
                    &self.prompts_list_version,
                    &data,
                    expected_id.as_ref(),
                )?
            {
                return Ok(PostOutcome::Value(value));
            }
        }
        if let Some(data) = parser.flush()
            && let Some(value) = parse_sse_payload(
                &self.tools_list_version,
                &self.prompts_list_version,
                &data,
                expected_id.as_ref(),
            )?
        {
            return Ok(PostOutcome::Value(value));
        }
        Ok(PostOutcome::Value(Value::Null))
    }

    /// Read `text/event-stream` chunks until the response with `expected_id` arrives or the
    /// deadline (`self.timeout_ms`) elapses.
    async fn read_sse_response(
        &self,
        resp: &mut reqwest::Response,
        expected_id: Option<&Value>,
        method: &str,
    ) -> Result<Value, McpError> {
        let mut parser = SseParser::default();
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(self.timeout_ms);

        loop {
            let mut consumed = 0usize;
            while let Some(rel) = buf[consumed..].iter().position(|&b| b == b'\n') {
                let end = consumed + rel;
                let line = String::from_utf8_lossy(&buf[consumed..end]);
                consumed = end + 1;
                if let Some(data) = parser.feed_line(&line)
                    && let Some(value) = parse_sse_payload(
                        &self.tools_list_version,
                        &self.prompts_list_version,
                        &data,
                        expected_id,
                    )?
                {
                    return Ok(value);
                }
            }
            if consumed > 0 {
                buf.drain(..consumed);
            }

            let chunk = match tokio::time::timeout_at(deadline, resp.chunk()).await {
                Ok(Ok(chunk)) => chunk,
                Ok(Err(err)) => {
                    if err.is_timeout() {
                        return Err(McpError::Timeout { method: method.to_string(), timeout_ms: self.timeout_ms });
                    }
                    return Err(self.transport_err(format!(
                        "MCP server `{}` SSE stream error for `{method}`: {}",
                        self.server_name,
                        err.without_url()
                    )));
                }
                Err(_) => {
                    return Err(McpError::Timeout { method: method.to_string(), timeout_ms: self.timeout_ms });
                }
            };

            match chunk {
                Some(bytes) => {
                    if buf.len().saturating_add(bytes.len()) > MAX_MCP_RESPONSE_BYTES {
                        return Err(self.transport_err(format!(
                            "MCP server `{}` SSE response exceeded {MAX_MCP_RESPONSE_BYTES} bytes for `{method}`",
                            self.server_name
                        )));
                    }
                    buf.extend_from_slice(&bytes);
                }
                None => {
                    // Flush trailing bytes without a final newline, then close the event.
                    if !buf.is_empty() {
                        let line = String::from_utf8_lossy(&buf);
                        if let Some(data) = parser.feed_line(&line)
                            && let Some(value) = parse_sse_payload(
                                &self.tools_list_version,
                                &self.prompts_list_version,
                                &data,
                                expected_id,
                            )?
                        {
                            return Ok(value);
                        }
                        buf.clear();
                    }
                    if let Some(data) = parser.flush()
                        && let Some(value) = parse_sse_payload(
                            &self.tools_list_version,
                            &self.prompts_list_version,
                            &data,
                            expected_id,
                        )?
                    {
                        return Ok(value);
                    }
                    return Err(self.transport_err(format!(
                        "MCP server `{}` closed SSE stream before response to `{method}` (id {expected_id:?})",
                        self.server_name
                    )));
                }
            }
        }
    }

    async fn send_notification(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        let mut message = json!({"jsonrpc": "2.0", "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        let mut resp = self.send_post_following_redirects(&message, method).await?;
        if let Some(session) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *lock_std(&self.session_id) = Some(session.to_string());
        }
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        if matches!(status.as_u16(), 400 | 401 | 404) {
            *lock_std(&self.session_id) = None;
            tracing::debug!(server = %self.server_name, status = status.as_u16(), "MCP HTTP notification got session-expired status (session cleared)");
            return Ok(());
        }
        let text = read_body_text(&mut resp, self.timeout_ms).await.unwrap_or_default();
        Err(self.http_status_error(method, status.as_u16(), &text))
    }

    /// Re-run `initialize` + `notifications/initialized` while `io_lock` is held.
    async fn reinitialize_locked(&self) -> Result<(), McpError> {
        *lock_std(&self.session_id) = None;
        *lock_std(&self.protocol_version) = None;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let body = initialize_request_body(id);
        match self.post_rpc(&body, "initialize").await? {
            PostOutcome::Value(result) => {
                self.store_protocol_version(&result);
                let _ = self.send_notification("notifications/initialized", None).await;
                // The background GET listener captured the old session id; restart it so
                // list_changed notifications keep flowing on the new session.
                self.restart_notification_listener();
                Ok(())
            }
            PostOutcome::SessionExpired => Err(self.transport_err(format!(
                "MCP server `{}`: re-initialize failed (session rejected)",
                self.server_name
            ))),
        }
    }

    fn store_protocol_version(&self, result: &Value) {
        if let Some(version) = result.get("protocolVersion").and_then(Value::as_str).filter(|v| !v.is_empty()) {
            *lock_std(&self.protocol_version) = Some(version.to_string());
        }
    }

    /// Restart the background GET listener after the session id changed (re-initialize).
    fn restart_notification_listener(&self) {
        if !self.listener_started.load(Ordering::SeqCst) {
            return;
        }
        let Some(transport) = lock_std(&self.self_weak).as_ref().and_then(Weak::upgrade) else {
            return;
        };
        if let Some(handle) = lock_std(&self.listener_handle).take() {
            handle.abort();
        }
        self.listener_started.store(false, Ordering::SeqCst);
        transport.spawn_notification_listener();
    }

    /// Start a best-effort background `GET <url>` SSE stream to receive server-initiated
    /// notifications (`notifications/tools/list_changed` / `notifications/prompts/list_changed`).
    /// Safe to call once after the handshake (subsequent calls are no-ops); any connection
    /// failure exits quietly.
    pub fn spawn_notification_listener(self: &Arc<Self>) {
        if self.listener_started.swap(true, Ordering::SeqCst) {
            return;
        }
        *lock_std(&self.self_weak) = Some(Arc::downgrade(self));
        let url = self.url.clone();
        let client = self.client.clone();
        let headers = self.headers.clone();
        let session_id = self.session_id();
        let protocol_version = lock_std(&self.protocol_version).clone();
        let tools_version = Arc::clone(&self.tools_list_version);
        let prompts_version = Arc::clone(&self.prompts_list_version);
        let closed = Arc::clone(&self.closed);

        let handle = tokio::spawn(async move {
            run_get_listener(
                url,
                client,
                headers,
                session_id,
                protocol_version,
                tools_version,
                prompts_version,
                closed,
            )
            .await;
        });
        if let Some(old) = lock_std(&self.listener_handle).replace(handle) {
            old.abort();
        }
    }
}

/// Validate one manual redirect target for MCP HTTP requests: only http/https, never cloud
/// metadata, and private/loopback targets are rejected unless they are the same host as the
/// explicitly configured initial endpoint (local/private MCP deployments).
async fn validate_mcp_redirect_target(initial: &Url, target: &Url) -> Result<(), String> {
    if target.scheme() != "http" && target.scheme() != "https" {
        return Err(format!(
            "scheme `{}` is not allowed (only http and https are permitted)",
            target.scheme()
        ));
    }
    let policy = crate::browser::policy::BrowserPolicyConfig::default();
    match crate::browser::policy::check_url_policy_async(target.as_str(), &policy).await {
        Ok(()) => Ok(()),
        Err(reason) => {
            if reason.contains("cloud metadata") {
                return Err(reason);
            }
            let same_host = initial
                .host_str()
                .zip(target.host_str())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
            if same_host && reason.contains("private/loopback") {
                Ok(())
            } else {
                Err(reason)
            }
        }
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Open the background GET SSE stream, following redirects manually with the same policy
/// and cross-origin header stripping as POST requests. Returns `None` when the server does
/// not offer a GET stream (non-2xx, non-SSE, network error) or a hop is blocked.
async fn open_get_stream(
    initial_url: &str,
    client: &reqwest::Client,
    headers: &HashMap<String, String>,
    session_id: Option<&str>,
    protocol_version: Option<&str>,
) -> Option<reqwest::Response> {
    let initial = Url::parse(initial_url).ok()?;
    let mut current = initial.clone();
    let mut custom_headers = headers.clone();
    let mut include_session = session_id.is_some();
    let mut include_protocol = protocol_version.is_some();
    let mut redirects = 0usize;
    loop {
        let mut req = client
            .get(current.clone())
            .header("Accept", "text/event-stream");
        for (key, value) in &custom_headers {
            req = req.header(key.as_str(), value.as_str());
        }
        if include_session && let Some(session) = session_id {
            req = req.header("Mcp-Session-Id", session);
        }
        if include_protocol && let Some(version) = protocol_version {
            req = req.header("MCP-Protocol-Version", version);
        }
        let resp = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                tracing::debug!(error = %err.without_url(), "MCP HTTP GET stream connect failed (ignored)");
                return None;
            }
        };
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(next_raw) = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            if redirects >= MAX_MCP_REDIRECTS {
                tracing::debug!("MCP HTTP GET stream exceeded redirect limit (ignored)");
                return None;
            }
            let Ok(next) = current.join(next_raw) else {
                tracing::debug!("MCP HTTP GET stream invalid redirect location (ignored)");
                return None;
            };
            if let Err(reason) = validate_mcp_redirect_target(&initial, &next).await {
                tracing::debug!(%reason, "MCP HTTP GET stream redirect blocked (ignored)");
                return None;
            }
            if !same_origin(&current, &next) {
                custom_headers.clear();
                include_session = false;
                include_protocol = false;
            }
            current = next;
            redirects += 1;
            continue;
        }
        if !resp.status().is_success() {
            tracing::debug!(status = %resp.status(), "MCP HTTP GET stream not available (ignored)");
            return None;
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !content_type.contains("text/event-stream") {
            return None;
        }
        return Some(resp);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_get_listener(
    url: String,
    client: reqwest::Client,
    headers: HashMap<String, String>,
    session_id: Option<String>,
    protocol_version: Option<String>,
    tools_version: Arc<AtomicU64>,
    prompts_version: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
) {
    if closed.load(Ordering::SeqCst) {
        return;
    }
    let Some(mut resp) = open_get_stream(
        &url,
        &client,
        &headers,
        session_id.as_deref(),
        protocol_version.as_deref(),
    )
    .await
    else {
        return;
    };

    let mut parser = SseParser::default();
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    while !closed.load(Ordering::SeqCst) {
        match tokio::time::timeout(LISTENER_IDLE_TICK, resp.chunk()).await {
            Ok(Ok(Some(bytes))) => {
                if buf.len().saturating_add(bytes.len()) > MAX_MCP_RESPONSE_BYTES {
                    tracing::debug!("MCP HTTP GET stream overflowed buffer; stopping listener");
                    break;
                }
                buf.extend_from_slice(&bytes);
                let mut consumed = 0usize;
                while let Some(rel) = buf[consumed..].iter().position(|&b| b == b'\n') {
                    let end = consumed + rel;
                    let line = String::from_utf8_lossy(&buf[consumed..end]);
                    consumed = end + 1;
                    if let Some(data) = parser.feed_line(&line) {
                        note_sse_notification(&tools_version, &prompts_version, &data);
                    }
                }
                if consumed > 0 {
                    buf.drain(..consumed);
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) => break, // EOF or transport error → stop silently
            Err(_) => continue,                  // idle tick: re-check `closed`
        }
    }
}

/// Inspect one SSE `data:` payload on the background GET stream and bump the matching
/// list_changed counter. Non-JSON payloads are ignored.
fn note_sse_notification(tools_version: &AtomicU64, prompts_version: &AtomicU64, data: &str) {
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    if is_tools_list_changed(&value) {
        tools_version.fetch_add(1, Ordering::SeqCst);
    } else if is_prompts_list_changed(&value) {
        prompts_version.fetch_add(1, Ordering::SeqCst);
    }
}

fn initialize_request_body(id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": MCP_CLIENT_NAME, "version": MCP_CLIENT_VERSION},
        }
    })
}

#[async_trait]
impl McpTransport for HttpTransport {
    async fn request(&self, method: &str, params: Option<Value>) -> Result<Value, McpError> {
        let _guard = self.io_lock.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Err(self.transport_err(format!("MCP HTTP transport `{}` is closed", self.server_name)));
        }

        if method == "initialize" {
            // A fresh initialize negotiates a brand-new session.
            *lock_std(&self.session_id) = None;
        }

        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let body = request_body(id, method, params.clone());
        let result = match self.post_rpc(&body, method).await? {
            PostOutcome::Value(value) => value,
            PostOutcome::SessionExpired => {
                // 400/401/404 with an active session: re-initialize once and retry once.
                self.reinitialize_locked().await?;
                let retry_id = self.next_id.fetch_add(1, Ordering::SeqCst);
                let retry_body = request_body(retry_id, method, params);
                match self.post_rpc(&retry_body, method).await? {
                    PostOutcome::Value(value) => value,
                    PostOutcome::SessionExpired => {
                        return Err(self.transport_err(format!(
                            "MCP server `{}` session still invalid after re-initialize (HTTP 400/401/404)",
                            self.server_name
                        )));
                    }
                }
            }
        };

        if method == "initialize" {
            self.store_protocol_version(&result);
            self.restart_notification_listener();
        }
        Ok(result)
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpError> {
        let _guard = self.io_lock.lock().await;
        if self.closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.send_notification(method, params).await
    }

    async fn close(&self) -> Result<(), McpError> {
        self.closed.store(true, Ordering::SeqCst);
        *lock_std(&self.session_id) = None;
        if let Some(handle) = lock_std(&self.listener_handle).take() {
            handle.abort();
        }
        Ok(())
    }

    fn tools_list_version(&self) -> Option<Arc<AtomicU64>> {
        Some(Arc::clone(&self.tools_list_version))
    }

    fn prompts_list_version(&self) -> Option<Arc<AtomicU64>> {
        Some(Arc::clone(&self.prompts_list_version))
    }
}

fn request_body(id: u64, method: &str, params: Option<Value>) -> Value {
    let mut message = json!({"jsonrpc": "2.0", "id": id, "method": method});
    if let Some(params) = params {
        message["params"] = params;
    }
    message
}

fn lock_std<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

async fn read_body_bytes(resp: &mut reqwest::Response, timeout_ms: u64) -> Result<Vec<u8>, String> {
    let read = async {
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| err.without_url().to_string())? {
            if out.len().saturating_add(chunk.len()) > MAX_MCP_RESPONSE_BYTES {
                return Err(format!("body exceeded {MAX_MCP_RESPONSE_BYTES}-byte limit"));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms), read).await {
        Ok(result) => result,
        Err(_) => Err(format!("body read timed out after {timeout_ms} ms")),
    }
}

async fn read_body_text(resp: &mut reqwest::Response, timeout_ms: u64) -> Result<String, String> {
    let bytes = read_body_bytes(resp, timeout_ms).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn rpc_error_from(error: &Value) -> McpError {
    McpError::Rpc {
        code: error.get("code").and_then(Value::as_i64).unwrap_or(-1),
        message: error.get("message").and_then(Value::as_str).unwrap_or("unknown error").to_string(),
        data: error.get("data").cloned().filter(|data| !data.is_null()),
    }
}

fn is_tools_list_changed(value: &Value) -> bool {
    value.get("method").and_then(Value::as_str) == Some("notifications/tools/list_changed")
}

fn is_prompts_list_changed(value: &Value) -> bool {
    value.get("method").and_then(Value::as_str) == Some("notifications/prompts/list_changed")
}

fn note_notification(
    tools_version: &AtomicU64,
    prompts_version: &AtomicU64,
    value: &Value,
) -> bool {
    if value.get("method").is_some() {
        if is_tools_list_changed(value) {
            tools_version.fetch_add(1, Ordering::SeqCst);
        } else if is_prompts_list_changed(value) {
            prompts_version.fetch_add(1, Ordering::SeqCst);
        }
        return true;
    }
    false
}

/// Extract `result` from a single JSON-RPC response `Value` (or search a batch array for
/// `expected_id`). Returns `Ok(None)` when `value` is a notification / unrelated response.
///
/// When `expected_id` is `Some`, the message MUST carry a matching non-null `id`: a malformed
/// message without an `id` is never accepted as the current request's response (otherwise an
/// SSE stream containing one could make later requests consume the wrong payload).
fn extract_json_rpc_result(
    tools_version: &AtomicU64,
    prompts_version: &AtomicU64,
    value: &Value,
    expected_id: Option<&Value>,
) -> Result<Option<Value>, McpError> {
    if let Some(items) = value.as_array() {
        for item in items {
            if let Some(result) =
                extract_json_rpc_result(tools_version, prompts_version, item, expected_id)?
            {
                return Ok(Some(result));
            }
        }
        return Ok(None);
    }
    if note_notification(tools_version, prompts_version, value) {
        return Ok(None);
    }
    if let Some(expected) = expected_id {
        match value.get("id") {
            Some(got) if got == expected => {}
            _ => return Ok(None),
        }
    } else if value.get("id").is_some() && value.get("result").is_none() && value.get("error").is_none() {
        return Ok(None);
    }
    if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
        return Err(rpc_error_from(error));
    }
    Ok(Some(value.get("result").cloned().unwrap_or(Value::Null)))
}

/// Parse one SSE `data:` payload. Returns `Ok(Some(result))` only when it is the matching
/// JSON-RPC response; notifications (including tools/prompts `list_changed`) bump counters
/// and return `Ok(None)`.
fn parse_sse_payload(
    tools_version: &AtomicU64,
    prompts_version: &AtomicU64,
    data: &str,
    expected_id: Option<&Value>,
) -> Result<Option<Value>, McpError> {
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(None);
    }
    let value: Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(err) => {
            tracing::debug!(error = %err, "skipping non-JSON MCP SSE event");
            return Ok(None);
        }
    };
    extract_json_rpc_result(tools_version, prompts_version, &value, expected_id)
}

/// Incremental SSE event parser (spec: fields separated by `:`, `data:` lines joined with
/// `\n`, events dispatched on blank lines, comments starting with `:` ignored).
#[derive(Default)]
struct SseParser {
    data: String,
    has_data: bool,
}

impl SseParser {
    fn feed_line(&mut self, raw_line: &str) -> Option<String> {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            return self.flush();
        }
        if line.starts_with(':') {
            return None;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            if self.has_data {
                self.data.push('\n');
            }
            self.data.push_str(value);
            self.has_data = true;
        }
        None
    }

    fn flush(&mut self) -> Option<String> {
        if !self.has_data {
            return None;
        }
        self.has_data = false;
        Some(std::mem::take(&mut self.data))
    }
}

/// Replace query parameter values in a URL with `***` (and redact userinfo password if present)
/// so management status payloads and error strings never leak tokens in URLs.
pub fn redact_url(raw: &str) -> String {
    let fallback = || {
        if let Some((base, query)) = raw.split_once('?') {
            format!("{base}?{}", redact_raw_query(query))
        } else {
            raw.to_string()
        }
    };
    match reqwest::Url::parse(raw) {
        Ok(mut parsed) => {
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("***"));
            }
            if !parsed.username().is_empty() {
                let _ = parsed.set_username("***");
            }
            if let Some(query) = parsed.query() {
                parsed.set_query(Some(&redact_raw_query(query)));
            }
            parsed.to_string()
        }
        Err(_) => fallback(),
    }
}

fn redact_raw_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| {
            if pair.is_empty() {
                return String::new();
            }
            match pair.split_once('=') {
                Some((key, _)) => format!("{key}=***"),
                None => format!("{pair}=***"),
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Redact secret-looking values in command arguments (`--api-key=...`, `--token=...` and
/// flag/value pairs like `--token secret`).
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            out.push("***".to_string());
            redact_next = false;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if is_secret_flag(flag) {
                out.push(format!("{flag}=***"));
            } else {
                out.push(arg.clone());
            }
            continue;
        }
        if is_secret_flag(arg) {
            redact_next = true;
        }
        out.push(arg.clone());
    }
    out
}

fn is_secret_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    lower.contains("token") || lower.contains("key") || lower.contains("secret")
}

/// Human-readable, redacted `target` for a server config (HTTP URL with redacted query, or
/// `command args...` with secret arguments masked).
pub fn format_server_target(config: &McpServerConfig) -> String {
    if let Some(url) = config.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        if config.is_http() || config.command.as_deref().map(str::trim).unwrap_or("").is_empty() {
            return redact_url(url);
        }
    }
    let command = config.command.as_deref().unwrap_or("").trim();
    if !command.is_empty() {
        let args = redact_args(&config.args);
        if args.is_empty() {
            return command.to_string();
        }
        return format!("{command} {}", args.join(" "));
    }
    config.url.as_deref().map(redact_url).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_masks_query_values_and_keeps_structure() {
        let redacted = redact_url("http://127.0.0.1:8080/mcp?token=SECRET_TOKEN&mode=fast");
        assert!(redacted.contains("token=***"), "{redacted}");
        assert!(redacted.contains("mode=***"), "{redacted}");
        assert!(!redacted.contains("SECRET_TOKEN"), "{redacted}");
        assert!(!redacted.contains("fast"), "{redacted}");
        assert_eq!(
            redact_url("https://user:pass@example.com/mcp?api_key=abc"),
            "https://***:***@example.com/mcp?api_key=***"
        );
        assert_eq!(redact_url("http://localhost:1/mcp"), "http://localhost:1/mcp");
    }

    #[test]
    fn redact_args_masks_key_token_values() {
        let args = vec![
            "-y".to_string(),
            "pkg".to_string(),
            "--api-key=sk-live-123".to_string(),
            "--token".to_string(),
            "tok-live-456".to_string(),
            "path/to/file".to_string(),
        ];
        let redacted = redact_args(&args).join(" ");
        assert_eq!(redacted, "-y pkg --api-key=*** --token *** path/to/file");
    }

    #[test]
    fn sse_parser_handles_crlf_multiline_and_comments() {
        let mut parser = SseParser::default();
        assert!(parser.feed_line(": keep-alive").is_none());
        assert!(parser.feed_line("event: message").is_none());
        assert!(parser.feed_line("data: {\"a\":").is_none());
        assert!(parser.feed_line("data: 1}").is_none());
        let data = parser.feed_line("").expect("dispatch on blank line");
        assert_eq!(data, "{\"a\":\n1}");
        assert!(parser.feed_line("").is_none(), "empty buffer does not re-dispatch");
        assert!(parser.feed_line("data: {\"b\":2}\r").is_none());
        assert!(parser.feed_line("\r").is_some(), "CRLF blank line dispatches");
    }

    #[test]
    fn json_rpc_response_matching_requires_exact_id_and_tracks_prompts_list_changed() {
        let tools = AtomicU64::new(0);
        let prompts = AtomicU64::new(0);
        let expected = json!(7);

        // Missing id / null id / wrong id are never accepted as the response.
        let no_id = json!({"jsonrpc": "2.0", "result": {"ok": true}});
        assert_eq!(
            extract_json_rpc_result(&tools, &prompts, &no_id, Some(&expected)).unwrap(),
            None
        );
        let null_id = json!({"jsonrpc": "2.0", "id": null, "result": {"ok": true}});
        assert_eq!(
            extract_json_rpc_result(&tools, &prompts, &null_id, Some(&expected)).unwrap(),
            None
        );
        let wrong = json!({"jsonrpc": "2.0", "id": 8, "result": {"ok": true}});
        assert_eq!(
            extract_json_rpc_result(&tools, &prompts, &wrong, Some(&expected)).unwrap(),
            None
        );
        let matching = json!({"jsonrpc": "2.0", "id": 7, "result": {"ok": true}});
        assert_eq!(
            extract_json_rpc_result(&tools, &prompts, &matching, Some(&expected)).unwrap(),
            Some(json!({"ok": true}))
        );

        // An SSE payload with notifications bumps the right counters and yields no result.
        let notify_tools = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}";
        assert_eq!(
            parse_sse_payload(&tools, &prompts, notify_tools, Some(&expected)).unwrap(),
            None
        );
        assert_eq!(tools.load(Ordering::SeqCst), 1);
        assert_eq!(prompts.load(Ordering::SeqCst), 0);

        let notify_prompts = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/prompts/list_changed\"}";
        assert_eq!(
            parse_sse_payload(&tools, &prompts, notify_prompts, Some(&expected)).unwrap(),
            None
        );
        assert_eq!(tools.load(Ordering::SeqCst), 1);
        assert_eq!(prompts.load(Ordering::SeqCst), 1);

        // A batch containing a notification and the real response returns the response only.
        let batch = json!([
            {"jsonrpc": "2.0", "method": "notifications/prompts/list_changed"},
            {"jsonrpc": "2.0", "result": "stray no id"},
            {"jsonrpc": "2.0", "id": 7, "result": {"ok": "batch"}}
        ]);
        assert_eq!(
            extract_json_rpc_result(&tools, &prompts, &batch, Some(&expected)).unwrap(),
            Some(json!({"ok": "batch"}))
        );
        assert_eq!(prompts.load(Ordering::SeqCst), 2);
    }
}
