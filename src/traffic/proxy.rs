//! Per-command local HTTP capture proxy for agent-initiated shell traffic (`bash` + skill
//! shell embeds).
//!
//! * Binds `127.0.0.1:0` for the lifetime of one command; the port is released when the
//!   command finishes (foreground wait/timeout/cancel or background monitor completion).
//! * Plain HTTP forward-proxy requests (absolute-URI) are forwarded over a direct TCP
//!   connection, streaming the full request/response while capturing headers, a bounded body
//!   slice, status, timings and byte counts into [`TrafficStore::record_exchange`].
//! * HTTPS `CONNECT` requests open a TCP tunnel and record metadata only (`method: "CONNECT"`,
//!   `url: "host:port"`, status, duration, tunnel byte counts, `resource_type: "Other"`).
//! * Targets are validated with the repository URL/SSRF policy
//!   ([`crate::browser::policy::check_url_policy_async`]). Cloud metadata is always blocked;
//!   domain allow/deny lists come from [`BrowserPolicyConfig`]. The default shell policy keeps
//!   `block_private = false` because the shell already has direct local/private network access
//!   (the proxy must not take capabilities away or add new ones).
//! * Forwarding uses raw TCP (no HTTP client environment proxy), and self-targeting requests
//!   are rejected, so the proxy cannot recurse into itself.
//! * Credential-bearing headers (`Authorization`, `Cookie`, ...) are redacted and captured
//!   header/body sizes are bounded.

use crate::browser::policy::{BrowserPolicyConfig, resolve_url_for_connect_async};
use crate::traffic::{
    NewTrafficExchange, TrafficConfig, TrafficStore, TrafficState, bash_proxy_owner,
    build_body_from_bytes, infer_resource_type, is_script_resource, sanitize_captured_headers,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use url::Url;

const PROXY_SELF_LOOP_MESSAGE: &str = "proxy loop target rejected";
const CONNECT_RESPONSE_200: &str = "HTTP/1.1 200 Connection Established\r\nProxy-Agent: 0xSY-Agent\r\n\r\n";
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_CONNECTION_TASKS_WAIT: Duration = Duration::from_secs(2);

/// Configuration for one per-command capture proxy instance.
#[derive(Debug, Clone)]
pub struct TrafficProxyConfig {
    /// Owner recorded on every entry (e.g. `main:bash-proxy`).
    pub owner: String,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    /// URL/SSRF policy applied to every forward target (HTTP and CONNECT).
    pub policy: BrowserPolicyConfig,
    /// Project scope hard gate applied to every forward target (HTTP and CONNECT) before the
    /// URL/SSRF policy; violations are rejected with 403 and recorded as failed traffic.
    pub scope: Option<Arc<crate::scope::ScopePolicy>>,
    /// TCP connect timeout to the upstream target.
    pub connect_timeout: Duration,
    /// Per-read/write timeout while copying bodies / tunnels.
    pub io_timeout: Duration,
    /// Maximum request/response header block accepted from a client/upstream.
    pub max_header_bytes: usize,
    /// Extra `NO_PROXY` entries appended after the proxy's own loopback endpoints.
    pub extra_no_proxy: Vec<String>,
}

impl Default for TrafficProxyConfig {
    fn default() -> Self {
        Self {
            owner: bash_proxy_owner(None),
            session_id: None,
            project_id: None,
            policy: shell_proxy_policy(),
            scope: None,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
            max_header_bytes: 64 * 1024,
            extra_no_proxy: Vec::new(),
        }
    }
}

/// Default policy for shell-captured traffic: reuse the repository URL policy (metadata
/// always blocked, domain allow/deny lists honored) but keep local/private targets reachable
/// since the shell can already connect to them directly.
pub fn shell_proxy_policy() -> BrowserPolicyConfig {
    BrowserPolicyConfig { block_private: false, ..BrowserPolicyConfig::default() }
}

/// Cloneable handle bundling the target store with per-command attribution. Built from a
/// [`crate::tools::contract::ToolContext`] by bash / skill shell; `None` when the context has
/// no attached traffic store (CLI) or traffic capture is disabled.
#[derive(Clone)]
pub struct ShellTraffic {
    pub store: Arc<TrafficStore>,
    pub config: TrafficProxyConfig,
}

impl std::fmt::Debug for ShellTraffic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellTraffic").field("config", &self.config).finish()
    }
}

impl ShellTraffic {
    /// Build a shell capture handle when `store` is enabled. Returns `None` when capture is
    /// disabled or `max_entries == 0` so callers skip proxy startup/injection silently.
    pub fn from_store(
        store: Arc<TrafficStore>,
        caller_id: Option<&str>,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Option<Self> {
        Self::from_store_with_scope(store, caller_id, session_id, project_id, None)
    }

    /// Scope-aware variant of [`ShellTraffic::from_store`]: attaches the project scope policy
    /// so the per-command capture proxy enforces the same hard gate as the tools.
    pub fn from_store_with_scope(
        store: Arc<TrafficStore>,
        caller_id: Option<&str>,
        session_id: Option<&str>,
        project_id: Option<&str>,
        scope: Option<Arc<crate::scope::ScopePolicy>>,
    ) -> Option<Self> {
        let cfg = store.config();
        if !cfg.enabled || cfg.max_entries == 0 {
            return None;
        }
        Some(Self {
            store,
            config: TrafficProxyConfig {
                owner: bash_proxy_owner(caller_id),
                session_id: session_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string),
                project_id: project_id.map(str::trim).filter(|p| !p.is_empty()).map(str::to_string),
                scope,
                ..TrafficProxyConfig::default()
            },
        })
    }

    /// Scope-only proxy handle (BUG-07): enforces `scope` on every HTTP/CONNECT target through
    /// the local proxy without recording exchanges into the project traffic store. Used when
    /// traffic capture is disabled/unavailable so `bash` scope enforcement never depends on
    /// capture being enabled. Callers must fail closed if starting the proxy fails.
    pub fn from_scope(
        scope: Arc<crate::scope::ScopePolicy>,
        caller_id: Option<&str>,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Self {
        Self {
            store: Arc::new(TrafficStore::new(TrafficConfig {
                enabled: false,
                max_entries: 0,
                ..TrafficConfig::default()
            })),
            config: TrafficProxyConfig {
                owner: bash_proxy_owner(caller_id),
                session_id: session_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string),
                project_id: project_id.map(str::trim).filter(|p| !p.is_empty()).map(str::to_string),
                scope: Some(scope),
                ..TrafficProxyConfig::default()
            },
        }
    }

    /// Start a proxy for one command. Returns `None` (logged at debug) on bind/start failure so
    /// the caller never blocks the original command.
    pub async fn start_proxy(&self) -> Option<TrafficProxy> {
        match TrafficProxy::start(Arc::clone(&self.store), self.config.clone()).await {
            Ok(proxy) => Some(proxy),
            Err(err) => {
                tracing::debug!(%err, "shell traffic proxy failed to start; skipping proxy env injection");
                None
            }
        }
    }
}

/// Locally bound capture proxy. Dropping it shuts the listener down and releases the port.
pub struct TrafficProxy {
    addr: SocketAddr,
    no_proxy: String,
    shutdown_tx: watch::Sender<bool>,
    handle: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for TrafficProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficProxy").field("addr", &self.addr).finish()
    }
}

impl TrafficProxy {
    /// Bind `127.0.0.1:0` and spawn the accept loop.
    pub async fn start(store: Arc<TrafficStore>, config: TrafficProxyConfig) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind 127.0.0.1:0 failed: {e}"))?;
        let addr = listener.local_addr().map_err(|e| format!("local_addr failed: {e}"))?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let scope_enforced = config.scope.as_ref().is_some_and(|s| s.is_enforced());
        let no_proxy = build_no_proxy_list(addr.port(), scope_enforced, &config.extra_no_proxy);
        let ctx = Arc::new(ProxyContext {
            store,
            config,
            addr,
        });
        let handle = tokio::spawn(run_proxy(listener, ctx, shutdown_rx));
        Ok(Self {
            addr,
            no_proxy,
            shutdown_tx,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Proxy URL injected into `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// `NO_PROXY` list: when project scope is enforced, ONLY the proxy's own loopback endpoint
    /// (so local ports 8080/3000 or custom `extra_no_proxy` entries cannot bypass the scope
    /// proxy via `NO_PROXY`); otherwise the historical loopback/oxsy-web list (BUG-07).
    pub fn no_proxy_list(&self) -> String {
        self.no_proxy.clone()
    }

    /// Gracefully stop accepting connections and wait briefly for in-flight captures to finish
    /// writing (including CONNECT metadata / spawn_blocking store writes).
    pub async fn shutdown(mut self) {
        self.shutdown_inner().await;
    }

    async fn shutdown_inner(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = tokio::time::timeout(MAX_CONNECTION_TASKS_WAIT, handle).await;
        }
    }
}

impl Drop for TrafficProxy {
    fn drop(&mut self) {
        if self.handle.is_some() {
            let _ = self.shutdown_tx.send(true);
            if let Some(handle) = self.handle.take() {
                handle.abort();
            }
        }
    }
}

fn build_no_proxy_list(port: u16, scope_enforced: bool, extra_no_proxy: &[String]) -> String {
    let mut entries = vec![
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    if scope_enforced {
        return entries.join(",");
    }
    for default_entry in ["127.0.0.1:8080", "localhost:8080", "127.0.0.1:3000", "localhost:3000"] {
        entries.push(default_entry.to_string());
    }
    for item in extra_no_proxy {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !entries.iter().any(|e| e == trimmed) {
            entries.push(trimmed.to_string());
        }
    }
    entries.join(",")
}

/// Inject the proxy environment variables into a child command. Must be called after the
/// sensitive-environment filter (`apply_env_filter`) so the values are not stripped/overwritten.
pub fn apply_proxy_env(cmd: &mut tokio::process::Command, proxy: &TrafficProxy) {
    let url = proxy.url();
    let no_proxy = proxy.no_proxy_list();
    for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        cmd.env(key, &url);
    }
    for key in ["NO_PROXY", "no_proxy"] {
        cmd.env(key, &no_proxy);
    }
}

async fn run_proxy(listener: TcpListener, ctx: Arc<ProxyContext>, mut shutdown: watch::Receiver<bool>) {
    let mut conns: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nodelay(true);
                        let ctx = Arc::clone(&ctx);
                        let rx = shutdown.clone();
                        conns.spawn(async move {
                            let _ = handle_connection(stream, ctx, rx).await;
                        });
                    }
                    Err(_) => break,
                }
            }
            _ = conns.join_next(), if !conns.is_empty() => {}
        }
    }
    drop(listener);
    if !conns.is_empty() {
        let drain = async {
            while conns.join_next().await.is_some() {}
        };
        let _ = tokio::time::timeout(MAX_CONNECTION_TASKS_WAIT, drain).await;
    }
    conns.abort_all();
}

struct ProxyContext {
    store: Arc<TrafficStore>,
    config: TrafficProxyConfig,
    addr: SocketAddr,
}

/// Minimal buffered TCP wrapper used for both client and upstream connections.
struct HttpConn {
    stream: TcpStream,
    buf: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

impl HttpConn {
    fn new(stream: TcpStream) -> Self {
        Self { stream, buf: Vec::new() }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), String> {
        tokio::time::timeout(Duration::from_secs(10), self.stream.write_all(bytes))
            .await
            .map_err(|_| "write timed out".to_string())?
            .map_err(|e| format!("write failed: {e}"))
    }

    async fn fill(&mut self, timeout: Duration) -> Result<usize, String> {
        let mut tmp = [0u8; 8192];
        match tokio::time::timeout(timeout, self.stream.read(&mut tmp)).await {
            Ok(Ok(n)) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Ok(n)
            }
            Ok(Err(e)) => Err(format!("read failed: {e}")),
            Err(_) => Err("read timed out".to_string()),
        }
    }

    /// Read until `\r\n\r\n` (consuming the header block, keeping any bytes read past it).
    async fn read_head_bytes(&mut self, max_bytes: usize, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        loop {
            if let Some(pos) = find_subslice(&self.buf, b"\r\n\r\n") {
                let head: Vec<u8> = self.buf.drain(..pos + 4).collect();
                return Ok(Some(head));
            }
            if self.buf.len() > max_bytes {
                return Err(format!("header block exceeds {max_bytes} bytes"));
            }
            let n = self.fill(timeout).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err("connection closed before end of headers".to_string());
            }
        }
    }

    async fn read_some(&mut self, max: usize, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        if !self.buf.is_empty() {
            let take = self.buf.len().min(max.max(1));
            return Ok(Some(self.buf.drain(..take).collect()));
        }
        let mut tmp = vec![0u8; max.max(1).min(8192)];
        match tokio::time::timeout(timeout, self.stream.read(&mut tmp)).await {
            Ok(Ok(0)) => Ok(None),
            Ok(Ok(n)) => {
                tmp.truncate(n);
                Ok(Some(tmp))
            }
            Ok(Err(e)) => Err(format!("read failed: {e}")),
            Err(_) => Err("read timed out".to_string()),
        }
    }

    async fn read_exact_bytes(&mut self, n: usize, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let need = n - out.len();
            if !self.buf.is_empty() {
                let take = self.buf.len().min(need);
                out.extend(self.buf.drain(..take));
            } else {
                let chunk_len = need.min(4096);
                let mut tmp = vec![0u8; chunk_len];
                match tokio::time::timeout(timeout, self.stream.read(&mut tmp)).await {
                    Ok(Ok(0)) => return Err("unexpected EOF".to_string()),
                    Ok(Ok(got)) => out.extend_from_slice(&tmp[..got]),
                    Ok(Err(e)) => return Err(format!("read failed: {e}")),
                    Err(_) => return Err("read timed out".to_string()),
                }
            }
        }
        Ok(out)
    }

    async fn read_line(&mut self, max: usize, timeout: Duration) -> Result<Option<String>, String> {
        loop {
            if let Some(pos) = find_subslice(&self.buf, b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..pos + 2).collect();
                return Ok(Some(String::from_utf8_lossy(&line[..pos]).into_owned()));
            }
            if self.buf.len() > max {
                return Err(format!("line exceeds {max} bytes"));
            }
            let n = self.fill(timeout).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err("connection closed mid-line".to_string());
            }
        }
    }
}

#[derive(Debug, Clone)]
struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct ResponseHead {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

fn parse_request_head(bytes: &[u8]) -> Result<RequestHead, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").trim().to_string();
    let target = parts.next().unwrap_or("").trim().to_string();
    let _version = parts.next().unwrap_or("HTTP/1.1");
    if method.is_empty() || target.is_empty() {
        return Err("malformed request line".to_string());
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok(RequestHead { method, target, headers })
}

fn parse_response_head(bytes: &[u8]) -> Result<ResponseHead, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next().unwrap_or("");
    let status = parts
        .next()
        .unwrap_or("")
        .parse::<u16>()
        .map_err(|_| "malformed response status line".to_string())?;
    let reason = parts.next().unwrap_or("").trim().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok(ResponseHead { status, reason, headers })
}

fn header_value_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn header_mime(headers: &[(String, String)]) -> Option<String> {
    header_value_ci(headers, "content-type")
        .map(|ct| ct.split(';').next().unwrap_or(ct).trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

struct CaptureBuf {
    bytes: Vec<u8>,
    cap: usize,
    total: u64,
}

impl CaptureBuf {
    fn new(cap: usize) -> Self {
        Self { bytes: Vec::new(), cap, total: 0 }
    }

    fn push(&mut self, chunk: &[u8]) {
        self.total = self.total.saturating_add(chunk.len() as u64);
        if self.bytes.len() < self.cap {
            let remain = self.cap - self.bytes.len();
            let take = remain.min(chunk.len());
            self.bytes.extend_from_slice(&chunk[..take]);
        }
    }

    fn truncated(&self) -> bool {
        self.total > self.bytes.len() as u64
    }
}

async fn copy_exact(
    src: &mut HttpConn,
    dst: &mut HttpConn,
    mut remaining: u64,
    capture: &mut CaptureBuf,
    timeout: Duration,
) -> Result<(), String> {
    while remaining > 0 {
        let want = remaining.min(8192) as usize;
        let Some(chunk) = src.read_some(want, timeout).await? else {
            return Err("unexpected EOF in fixed-length body".to_string());
        };
        dst.write_all(&chunk).await?;
        capture.push(&chunk);
        remaining -= chunk.len() as u64;
    }
    Ok(())
}

async fn copy_until_eof(
    src: &mut HttpConn,
    dst: &mut HttpConn,
    capture: &mut CaptureBuf,
    timeout: Duration,
) -> Result<(), String> {
    while let Some(chunk) = src.read_some(8192, timeout).await? {
        dst.write_all(&chunk).await?;
        capture.push(&chunk);
    }
    Ok(())
}

async fn relay_chunked(
    src: &mut HttpConn,
    dst: &mut HttpConn,
    capture: &mut CaptureBuf,
    timeout: Duration,
) -> Result<(), String> {
    loop {
        let Some(line) = src.read_line(MAX_HEADER_LINE_BYTES, timeout).await? else {
            return Err("unexpected EOF in chunk header".to_string());
        };
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("invalid chunk size `{size_text}`"))?;
        dst.write_all(line.as_bytes()).await?;
        dst.write_all(b"\r\n").await?;
        if size == 0 {
            loop {
                let Some(trailer) = src.read_line(MAX_HEADER_LINE_BYTES, timeout).await? else {
                    break;
                };
                dst.write_all(trailer.as_bytes()).await?;
                dst.write_all(b"\r\n").await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(());
        }
        let mut remaining = size as u64;
        while remaining > 0 {
            let want = remaining.min(8192) as usize;
            let Some(chunk) = src.read_some(want, timeout).await? else {
                return Err("unexpected EOF in chunk data".to_string());
            };
            dst.write_all(&chunk).await?;
            capture.push(&chunk);
            remaining -= chunk.len() as u64;
        }
        let terminator = src.read_exact_bytes(2, timeout).await?;
        if terminator != b"\r\n" {
            return Err("malformed chunk terminator".to_string());
        }
        dst.write_all(b"\r\n").await?;
    }
}

fn is_hop_by_hop_request_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "proxy-connection" | "proxy-authorization" | "connection" | "keep-alive" | "expect"
    )
}

fn is_hop_by_hop_response_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "proxy-connection" | "connection" | "keep-alive"
    )
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost"
        || h == "::1"
        || h.starts_with("127.")
        || h == "0.0.0.0"
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    header_value_ci(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

fn content_length(headers: &[(String, String)]) -> Result<Option<u64>, String> {
    match header_value_ci(headers, "content-length") {
        None => Ok(None),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid Content-Length `{v}`")),
    }
}

fn absolute_target_url(method: &str, target: &str, headers: &[(String, String)]) -> Result<Url, String> {
    if target.starts_with('/') {
        let host = header_value_ci(headers, "host")
            .ok_or_else(|| "origin-form request without Host header".to_string())?;
        return Url::parse(&format!("http://{host}{target}"))
            .map_err(|e| format!("invalid origin-form target: {e}"));
    }
    let url = Url::parse(target).map_err(|e| format!("invalid proxy target URL: {e}"))?;
    if url.scheme() != "http" {
        if url.scheme() == "https" {
            return Err(format!("{method} with https absolute-URI is not supported; use CONNECT"));
        }
        return Err(format!("unsupported scheme `{}`", url.scheme()));
    }
    Ok(url)
}

fn origin_form(url: &Url) -> String {
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    path
}

fn infer_proxy_resource_type(
    method: &str,
    url: &str,
    req_headers: &[(String, String)],
    mime: Option<&str>,
) -> String {
    let m = mime.unwrap_or("").to_ascii_lowercase();
    let dest = header_value_ci(req_headers, "sec-fetch-dest")
        .unwrap_or("")
        .to_ascii_lowercase();
    let accept = header_value_ci(req_headers, "accept")
        .unwrap_or("")
        .to_ascii_lowercase();
    let xhr_hint = dest == "empty"
        || header_value_ci(req_headers, "x-requested-with").is_some()
        || (accept.contains("application/json") && !m.contains("html"));
    if m.contains("html") || m.contains("xhtml") {
        return if xhr_hint { "XHR" } else { "Document" }.to_string();
    }
    if dest == "document" && m.is_empty() {
        return "Document".to_string();
    }
    if m.contains("javascript") || m.contains("ecmascript") {
        return "Script".to_string();
    }
    if m.contains("css") {
        return "Stylesheet".to_string();
    }
    if m.starts_with("image/") {
        return "Image".to_string();
    }
    if m.starts_with("font/") || m.contains("font") {
        return "Font".to_string();
    }
    if m.starts_with("audio/") || m.starts_with("video/") {
        return "Media".to_string();
    }
    if m.contains("json") || m.contains("xml") || m.contains("graphql") {
        return "XHR".to_string();
    }
    if xhr_hint {
        return "XHR".to_string();
    }
    if matches!(m.as_str(), "text/plain" | "text/markdown") && method.eq_ignore_ascii_case("GET") {
        if let Some(kind) = infer_resource_type(Some(&m), url)
            && kind == "Document"
        {
            return kind;
        }
    }
    if m.is_empty() {
        if let Some(kind) = infer_resource_type(None, url) {
            return kind;
        }
        if method.eq_ignore_ascii_case("GET") && dest != "empty" {
            return "Document".to_string();
        }
    }
    "Other".to_string()
}

async fn store_record(store: Arc<TrafficStore>, exchange: NewTrafficExchange) {
    // Persist off the async worker; awaited so proxy shutdown waits for the write to land.
    let _ = tokio::task::spawn_blocking(move || store.record_exchange(exchange)).await;
}

async fn handle_connection(
    stream: TcpStream,
    ctx: Arc<ProxyContext>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let mut client = HttpConn::new(stream);
    let Some(head_bytes) = client
        .read_head_bytes(ctx.config.max_header_bytes, ctx.config.io_timeout)
        .await?
    else {
        return Ok(());
    };
    let request = parse_request_head(&head_bytes)?;
    if request.method.eq_ignore_ascii_case("CONNECT") {
        return handle_connect(client, request, ctx, shutdown).await;
    }
    handle_http(client, request, ctx).await
}

async fn handle_http(
    mut client: HttpConn,
    request: RequestHead,
    ctx: Arc<ProxyContext>,
) -> Result<(), String> {
    let started = Instant::now();
    let url = match absolute_target_url(&request.method, &request.target, &request.headers) {
        Ok(u) => u,
        Err(msg) => {
            let _ = respond_simple(&mut client, 400, "Bad Request", &msg).await;
            return Ok(());
        }
    };
    let url_str = url.to_string();
    let target_port = url.port_or_known_default().unwrap_or(80);
    let target_host = url.host_str().unwrap_or("").to_string();
    let requested_headers = sanitize_captured_headers(request.headers.iter().cloned());

    // Loop guard: never forward back into the proxy itself.
    if target_port == ctx.addr.port() && is_loopback_host(&target_host) {
        let _ = respond_simple(&mut client, 400, "Bad Request", PROXY_SELF_LOOP_MESSAGE).await;
        return Ok(());
    }

    // Project scope hard gate (before DNS resolution / connection): out-of-scope targets get
    // a 403 and a failed traffic record, matching the URL/SSRF policy rejection shape below.
    if let Some(scope) = &ctx.config.scope {
        if let Err(err) = scope.check_url(url_str.as_str()) {
            let message = format!("blocked by project scope: {err}");
            let _ = respond_simple(&mut client, 403, "Forbidden", &message).await;
            let exchange = NewTrafficExchange {
                owner: Some(ctx.config.owner.clone()),
                session_id: ctx.config.session_id.clone(),
                project_id: ctx.config.project_id.clone(),
                method: request.method.clone(),
                url: url_str,
                status: Some(403),
                status_text: Some("Forbidden".to_string()),
                resource_type: Some("Other".to_string()),
                state: TrafficState::Failed,
                duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                request: Some(empty_body(requested_headers)),
                error: Some(message),
                ..NewTrafficExchange::default()
            };
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
    }

    // Policy check + DNS resolution (fail closed): the validated addresses are pinned for the
    // actual TCP connection below, preventing DNS rebinding between check and connect.
    let resolved_addrs = match resolve_url_for_connect_async(url.as_str(), &ctx.config.policy).await {
        Ok(addrs) => addrs,
        Err(reason) => {
            let message = format!("blocked by policy: {reason}");
            let _ = respond_simple(&mut client, 403, "Forbidden", &message).await;
            let exchange = NewTrafficExchange {
                owner: Some(ctx.config.owner.clone()),
                session_id: ctx.config.session_id.clone(),
                project_id: ctx.config.project_id.clone(),
                method: request.method.clone(),
                url: url_str,
                status: Some(403),
                status_text: Some("Forbidden".to_string()),
                resource_type: Some("Other".to_string()),
                state: TrafficState::Failed,
                duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                request: Some(empty_body(requested_headers)),
                error: Some(message),
                ..NewTrafficExchange::default()
            };
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
    };

    // Read request body framing before connecting so malformed requests can get a 400.
    let req_chunked = is_chunked(&request.headers);
    let req_length = match content_length(&request.headers) {
        Ok(n) => n,
        Err(msg) => {
            let _ = respond_simple(&mut client, 400, "Bad Request", &msg).await;
            return Ok(());
        }
    };
    let expect_continue = header_value_ci(&request.headers, "expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));

    let connect_result = tokio::time::timeout(ctx.config.connect_timeout, async {
        let mut last_err: Option<std::io::Error> = None;
        for addr in &resolved_addrs {
            match TcpStream::connect(*addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "no validated upstream address")
        }))
    })
    .await;
    let upstream_stream = match connect_result {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            stream
        }
        Ok(Err(e)) => {
            let msg = format!("upstream connect failed: {e}");
            let _ = respond_simple(&mut client, 502, "Bad Gateway", &msg).await;
            let exchange = NewTrafficExchange {
                owner: Some(ctx.config.owner.clone()),
                session_id: ctx.config.session_id.clone(),
                project_id: ctx.config.project_id.clone(),
                method: request.method.clone(),
                url: url_str,
                status: Some(502),
                status_text: Some("Bad Gateway".to_string()),
                resource_type: Some("Other".to_string()),
                state: TrafficState::Failed,
                duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                request: Some(empty_body(requested_headers)),
                error: Some(msg),
                ..NewTrafficExchange::default()
            };
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
        Err(_) => {
            let msg = "upstream connect timed out".to_string();
            let _ = respond_simple(&mut client, 502, "Bad Gateway", &msg).await;
            let exchange = NewTrafficExchange {
                owner: Some(ctx.config.owner.clone()),
                session_id: ctx.config.session_id.clone(),
                project_id: ctx.config.project_id.clone(),
                method: request.method.clone(),
                url: url_str,
                status: Some(502),
                status_text: Some("Bad Gateway".to_string()),
                resource_type: Some("Other".to_string()),
                state: TrafficState::Failed,
                duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                request: Some(empty_body(requested_headers)),
                error: Some(msg),
                ..NewTrafficExchange::default()
            };
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
    };

    let mut upstream = HttpConn::new(upstream_stream);
    let request_mime = header_mime(&request.headers);
    let tcfg = ctx.store.config();
    let req_capture_cap = tcfg.max_body_bytes;

    // Forward request head (absolute URI rewritten to origin-form, hop-by-hop stripped).
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, origin_form(&url));
    let mut has_host = false;
    for (name, value) in &request.headers {
        if is_hop_by_hop_request_header(name) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        head.push_str(format!("{name}: {value}\r\n").as_str());
    }
    if !has_host {
        head.push_str(&format!("Host: {}\r\n", url.host_str().unwrap_or("")));
    }
    head.push_str("Connection: close\r\n\r\n");
    upstream.write_all(head.as_bytes()).await?;

    if expect_continue {
        client
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
    }

    // Stream the request body to the upstream while capturing a bounded slice.
    let mut req_capture = CaptureBuf::new(req_capture_cap);
    if req_chunked {
        relay_chunked(&mut client, &mut upstream, &mut req_capture, ctx.config.io_timeout).await?;
    } else if let Some(n) = req_length {
        copy_exact(&mut client, &mut upstream, n, &mut req_capture, ctx.config.io_timeout).await?;
    }

    let ttfb_ms = started.elapsed().as_secs_f64() * 1000.0;

    // Read the final response head (skip 1xx interim responses except 101).
    let response_head = loop {
        let Some(bytes) = upstream
            .read_head_bytes(ctx.config.max_header_bytes, ctx.config.io_timeout)
            .await?
        else {
            let msg = "upstream closed before response".to_string();
            let _ = respond_simple(&mut client, 502, "Bad Gateway", &msg).await;
            let exchange = NewTrafficExchange {
                owner: Some(ctx.config.owner.clone()),
                session_id: ctx.config.session_id.clone(),
                project_id: ctx.config.project_id.clone(),
                method: request.method.clone(),
                url: url_str,
                status: Some(502),
                status_text: Some("Bad Gateway".to_string()),
                resource_type: Some("Other".to_string()),
                state: TrafficState::Failed,
                duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                request: Some(build_request_body(
                    requested_headers.clone(),
                    &req_capture,
                    request_mime.as_deref(),
                    req_capture_cap,
                    req_length.is_some() || req_chunked,
                )),
                error: Some(msg),
                ..NewTrafficExchange::default()
            };
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        };
        let head = parse_response_head(&bytes)?;
        if (100..=199).contains(&head.status) && head.status != 101 {
            continue;
        }
        break head;
    };

    let response_mime = header_mime(&response_head.headers);
    let resource_type = infer_proxy_resource_type(
        &request.method,
        &url_str,
        &request.headers,
        response_mime.as_deref(),
    );
    let resp_capture_cap = if is_script_resource(Some(&resource_type), response_mime.as_deref()) {
        tcfg.script_max_body_bytes
    } else {
        tcfg.max_body_bytes
    };
    let response_headers = sanitize_captured_headers(response_head.headers.iter().cloned());
    let has_body = !request.method.eq_ignore_ascii_case("HEAD")
        && !matches!(response_head.status, 204 | 304)
        && !(100..=199).contains(&response_head.status);
    let resp_chunked = has_body && is_chunked(&response_head.headers);
    let resp_length = if has_body {
        match content_length(&response_head.headers) {
            Ok(n) => n,
            Err(_) => None,
        }
    } else {
        None
    };

    // Forward status line and headers to the client (Connection: close).
    let reason = if response_head.reason.is_empty() {
        status_reason(response_head.status).to_string()
    } else {
        response_head.reason.clone()
    };
    let mut out_head = format!("HTTP/1.1 {} {}\r\n", response_head.status, reason);
    for (name, value) in &response_head.headers {
        if is_hop_by_hop_response_header(name) {
            continue;
        }
        out_head.push_str(format!("{name}: {value}\r\n").as_str());
    }
    out_head.push_str("Connection: close\r\n\r\n");
    client.write_all(out_head.as_bytes()).await?;

    let mut resp_capture = CaptureBuf::new(resp_capture_cap);
    let body_result = if !has_body {
        Ok(())
    } else if resp_chunked {
        relay_chunked(&mut upstream, &mut client, &mut resp_capture, ctx.config.io_timeout).await
    } else if let Some(n) = resp_length {
        copy_exact(&mut upstream, &mut client, n, &mut resp_capture, ctx.config.io_timeout).await
    } else {
        copy_until_eof(&mut upstream, &mut client, &mut resp_capture, ctx.config.io_timeout).await
    };

    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    let request_body = build_request_body(
        requested_headers,
        &req_capture,
        request_mime.as_deref(),
        req_capture_cap,
        req_length.is_some() || req_chunked,
    );
    let response_body = Some(build_response_body(
        response_headers,
        &resp_capture,
        response_mime.as_deref(),
        resp_capture_cap,
        has_body,
    ));

    let (state, error) = match &body_result {
        Ok(()) => (TrafficState::Complete, None),
        Err(err) => (TrafficState::Failed, Some(err.clone())),
    };
    let exchange = NewTrafficExchange {
        owner: Some(ctx.config.owner.clone()),
        session_id: ctx.config.session_id.clone(),
        project_id: ctx.config.project_id.clone(),
        method: request.method.clone(),
        url: url_str,
        status: Some(response_head.status),
        status_text: Some(reason),
        mime: response_mime,
        resource_type: Some(resource_type),
        state,
        duration_ms: Some(duration_ms),
        ttfb_ms: Some(ttfb_ms),
        request: Some(request_body),
        response: response_body,
        request_body_bytes: (req_capture.total > 0).then_some(req_capture.total),
        response_body_bytes: Some(resp_capture.total),
        wire_bytes: Some(resp_capture.total),
        error,
        ..NewTrafficExchange::default()
    };
    store_record(Arc::clone(&ctx.store), exchange).await;

    if body_result.is_err() {
        return Err(body_result.err().unwrap_or_default());
    }
    Ok(())
}

fn empty_body(headers: BTreeMap<String, String>) -> crate::traffic::TrafficBody {
    crate::traffic::TrafficBody {
        headers,
        body: None,
        body_encoding: crate::traffic::BodyEncoding::Text,
        body_truncated: false,
        body_unavailable: false,
        body_partial: false,
    }
}

fn build_request_body(
    headers: BTreeMap<String, String>,
    capture: &CaptureBuf,
    mime: Option<&str>,
    max_body: usize,
    had_body: bool,
) -> crate::traffic::TrafficBody {
    if had_body || capture.total > 0 {
        build_body_from_bytes(
            headers,
            &capture.bytes,
            capture.total,
            mime,
            max_body,
            capture.truncated(),
        )
    } else {
        empty_body(headers)
    }
}

fn build_response_body(
    headers: BTreeMap<String, String>,
    capture: &CaptureBuf,
    mime: Option<&str>,
    max_body: usize,
    has_body: bool,
) -> crate::traffic::TrafficBody {
    if has_body {
        build_body_from_bytes(
            headers,
            &capture.bytes,
            capture.total,
            mime,
            max_body,
            capture.truncated(),
        )
    } else {
        empty_body(headers)
    }
}

async fn respond_simple(client: &mut HttpConn, status: u16, reason: &str, body: &str) -> Result<(), String> {
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    client.write_all(response.as_bytes()).await
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            443
        };
        return Some((host, port));
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            return port.parse::<u16>().ok().map(|p| (host.to_string(), p));
        }
    }
    Some((trimmed.to_string(), 443))
}

fn connect_policy_url(host: &str, port: u16) -> String {
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("https://{host_part}:{port}/")
}

async fn handle_connect(
    mut client: HttpConn,
    request: RequestHead,
    ctx: Arc<ProxyContext>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let started = Instant::now();
    let authority = request.target.trim().to_string();
    let requested_headers = sanitize_captured_headers(request.headers.iter().cloned());
    let Some((host, port)) = parse_authority(&authority) else {
        let _ = respond_simple(&mut client, 400, "Bad Request", "invalid CONNECT target").await;
        return Ok(());
    };
    let url = format!("{host}:{port}");
    let policy_url = connect_policy_url(&host, port);

    let connect_failure = |status: u16, reason: &'static str, message: String| NewTrafficExchange {
        owner: Some(ctx.config.owner.clone()),
        session_id: ctx.config.session_id.clone(),
        project_id: ctx.config.project_id.clone(),
        method: "CONNECT".to_string(),
        url: url.clone(),
        status: Some(status),
        status_text: Some(reason.to_string()),
        resource_type: Some("Other".to_string()),
        state: TrafficState::Failed,
        duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
        request: Some(empty_body(requested_headers.clone())),
        error: Some(message),
        ..NewTrafficExchange::default()
    };

    if port == ctx.addr.port() && is_loopback_host(&host) {
        let _ = respond_simple(&mut client, 400, "Bad Request", PROXY_SELF_LOOP_MESSAGE).await;
        let exchange = connect_failure(400, "Bad Request", PROXY_SELF_LOOP_MESSAGE.to_string());
        store_record(Arc::clone(&ctx.store), exchange).await;
        return Ok(());
    }
    // Project scope hard gate before DNS resolution / tunnel establishment.
    if let Some(scope) = &ctx.config.scope {
        if let Err(err) = scope.check_url(&policy_url) {
            let message = format!("blocked by project scope: {err}");
            let _ = respond_simple(&mut client, 403, "Forbidden", &message).await;
            let exchange = connect_failure(403, "Forbidden", message);
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
    }
    let resolved_addrs = match resolve_url_for_connect_async(&policy_url, &ctx.config.policy).await {
        Ok(addrs) => addrs,
        Err(reason) => {
            let message = format!("blocked by policy: {reason}");
            let _ = respond_simple(&mut client, 403, "Forbidden", &message).await;
            let exchange = connect_failure(403, "Forbidden", message);
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
    };

    let connect_result = tokio::time::timeout(ctx.config.connect_timeout, async {
        let mut last_err: Option<std::io::Error> = None;
        for addr in &resolved_addrs {
            match TcpStream::connect(*addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "no validated upstream address")
        }))
    })
    .await;
    let upstream_stream = match connect_result {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            stream
        }
        Ok(Err(e)) => {
            let msg = format!("CONNECT upstream connect failed: {e}");
            let _ = respond_simple(&mut client, 502, "Bad Gateway", &msg).await;
            let exchange = connect_failure(502, "Bad Gateway", msg);
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
        Err(_) => {
            let msg = "CONNECT upstream connect timed out".to_string();
            let _ = respond_simple(&mut client, 502, "Bad Gateway", &msg).await;
            let exchange = connect_failure(502, "Bad Gateway", msg);
            store_record(Arc::clone(&ctx.store), exchange).await;
            return Ok(());
        }
    };

    client.write_all(CONNECT_RESPONSE_200.as_bytes()).await?;
    let established_ms = started.elapsed().as_secs_f64() * 1000.0;

    // Relay bytes bidirectionally; any bytes the client sent right after the CONNECT head were
    // buffered in `client.buf` and are forwarded first.
    let leftover = std::mem::take(&mut client.buf);
    let (mut client_read, mut client_write) = client.stream.into_split();
    let (mut upstream_read, mut upstream_write) = upstream_stream.into_split();
    let mut client_to_upstream = 0u64;
    let mut upstream_to_client = 0u64;
    if !leftover.is_empty() {
        match upstream_write.write_all(&leftover).await {
            Ok(()) => client_to_upstream += leftover.len() as u64,
            Err(_) => {
                // Tunnel failed immediately; record the metadata and return.
                let exchange = NewTrafficExchange {
                    owner: Some(ctx.config.owner.clone()),
                    session_id: ctx.config.session_id.clone(),
                    project_id: ctx.config.project_id.clone(),
                    method: "CONNECT".to_string(),
                    url: url.clone(),
                    status: Some(200),
                    status_text: Some("Connection Established".to_string()),
                    resource_type: Some("Other".to_string()),
                    state: TrafficState::Failed,
                    duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                    ttfb_ms: Some(established_ms),
                    request: Some(empty_body(requested_headers)),
                    error: Some("failed to forward buffered tunnel bytes".to_string()),
                    ..NewTrafficExchange::default()
                };
                store_record(Arc::clone(&ctx.store), exchange).await;
                return Ok(());
            }
        }
    }

    let mut client_open = true;
    let mut upstream_open = true;
    let mut cbuf = [0u8; 16 * 1024];
    let mut ubuf = [0u8; 16 * 1024];
    loop {
        if *shutdown.borrow() {
            break;
        }
        if !client_open && !upstream_open {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            read = client_read.read(&mut cbuf), if client_open => {
                match read {
                    Ok(0) => {
                        client_open = false;
                        let _ = upstream_write.shutdown().await;
                    }
                    Ok(n) => {
                        if upstream_write.write_all(&cbuf[..n]).await.is_err() {
                            break;
                        }
                        client_to_upstream = client_to_upstream.saturating_add(n as u64);
                    }
                    Err(_) => break,
                }
            }
            read = upstream_read.read(&mut ubuf), if upstream_open => {
                match read {
                    Ok(0) => {
                        upstream_open = false;
                        let _ = client_write.shutdown().await;
                    }
                    Ok(n) => {
                        if client_write.write_all(&ubuf[..n]).await.is_err() {
                            break;
                        }
                        upstream_to_client = upstream_to_client.saturating_add(n as u64);
                    }
                    Err(_) => break,
                }
            }
        }
    }
    drop(client_read);
    drop(client_write);
    drop(upstream_read);
    drop(upstream_write);

    let total_bytes = client_to_upstream.saturating_add(upstream_to_client);
    let exchange = NewTrafficExchange {
        owner: Some(ctx.config.owner.clone()),
        session_id: ctx.config.session_id.clone(),
        project_id: ctx.config.project_id.clone(),
        method: "CONNECT".to_string(),
        url,
        status: Some(200),
        status_text: Some("Connection Established".to_string()),
        resource_type: Some("Other".to_string()),
        state: TrafficState::Complete,
        duration_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
        ttfb_ms: Some(established_ms),
        request: Some(empty_body(requested_headers)),
        response: None,
        response_body_bytes: Some(total_bytes),
        wire_bytes: Some(total_bytes),
        ..NewTrafficExchange::default()
    };
    store_record(Arc::clone(&ctx.store), exchange).await;
    Ok(())
}

/// Validate every CONNECT/hostname target with the repository policy. Exposed for tests.
pub fn policy_blocks_metadata(policy: &BrowserPolicyConfig, url: &str) -> bool {
    crate::browser::policy::check_url_policy(url, policy).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::{REDACTED_HEADER_VALUE, TrafficConfig, TrafficFilter};

    /// Minimal local HTTP upstream: `/missing` -> 404, everything else -> 200 HTML.
    async fn start_http_upstream() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (status, body) = if head.starts_with("GET /missing") {
                        ("404 Not Found", "missing page")
                    } else {
                        ("200 OK", "<html><body>hi proxy</body></html>")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    }

    /// Send one raw request through the proxy and read the whole (Connection: close) response.
    async fn send_raw(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn http_proxy_captures_agent_exchanges_and_redacts_credentials() {
        let upstream = start_http_upstream().await;
        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let proxy = TrafficProxy::start(
            Arc::clone(&store),
            TrafficProxyConfig {
                owner: bash_proxy_owner(Some("sub-9")),
                session_id: Some("sess-p".to_string()),
                project_id: Some("proj-p".to_string()),
                ..TrafficProxyConfig::default()
            },
        )
        .await
        .expect("proxy starts");

        let ok_url = format!("http://{upstream}/page?x=1");
        let resp = send_raw(
            proxy.addr(),
            &format!(
                "GET {ok_url} HTTP/1.1\r\nHost: {upstream}\r\nAuthorization: Bearer top-secret\r\nAccept: text/html\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("hi proxy"), "{resp}");

        let missing_url = format!("http://{upstream}/missing");
        let resp = send_raw(
            proxy.addr(),
            &format!("GET {missing_url} HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"), "{resp}");
        assert!(resp.contains("missing page"), "{resp}");

        let port = proxy.addr().port();
        assert!(proxy.url().starts_with("http://127.0.0.1:"));
        assert!(proxy.no_proxy_list().contains(&format!("127.0.0.1:{port}")));
        proxy.shutdown().await;

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 2, "both the 200 and the 404 are captured: {rows:?}");
        let not_found = &rows[0];
        assert_eq!(not_found.url, missing_url);
        assert_eq!(not_found.status, Some(404));
        let ok = &rows[1];
        assert_eq!(ok.source, "agent");
        assert_eq!(ok.owner.as_deref(), Some("sub-9:bash-proxy"));
        assert_eq!(ok.session_id.as_deref(), Some("sess-p"));
        assert_eq!(ok.project_id.as_deref(), Some("proj-p"));
        assert_eq!(ok.method, "GET");
        assert_eq!(ok.url, ok_url);
        assert_eq!(ok.status, Some(200));
        assert_eq!(ok.resource_type.as_deref(), Some("Document"));
        assert_eq!(ok.mime.as_deref(), Some("text/html"));
        assert_eq!(ok.state, TrafficState::Complete);
        assert!(ok.duration_ms.is_some());
        let detail = store.get(ok.id).unwrap();
        let request = detail.request.as_ref().expect("request captured");
        let auth = request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        assert_eq!(auth, Some(REDACTED_HEADER_VALUE));
        assert!(request.headers.keys().any(|k| k.eq_ignore_ascii_case("accept")));
        let response = detail.response.as_ref().expect("response captured");
        assert!(response.body.as_deref().unwrap_or("").contains("hi proxy"));
        assert!(response.headers.keys().any(|k| k.eq_ignore_ascii_case("content-type")));
        assert!(!serde_json::to_string(&detail).unwrap().contains("top-secret"));
    }

    #[tokio::test]
    async fn connect_tunnel_records_metadata_only_and_releases_the_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });

        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let proxy = TrafficProxy::start(
            Arc::clone(&store),
            TrafficProxyConfig {
                session_id: Some("sess-c".to_string()),
                ..TrafficProxyConfig::default()
            },
        )
        .await
        .expect("proxy starts");
        let proxy_addr = proxy.addr();

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            client.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_text = String::from_utf8_lossy(&head).into_owned();
        assert!(head_text.starts_with("HTTP/1.1 200"), "{head_text}");

        let payload = b"ping-through-tunnel";
        client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
        drop(client);
        proxy.shutdown().await;

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 1, "{rows:?}");
        let s = &rows[0];
        assert_eq!(s.source, "agent");
        assert_eq!(s.owner.as_deref(), Some("main:bash-proxy"));
        assert_eq!(s.session_id.as_deref(), Some("sess-c"));
        assert_eq!(s.method, "CONNECT");
        assert_eq!(s.url, echo_addr.to_string());
        assert_eq!(s.status, Some(200));
        assert_eq!(s.resource_type.as_deref(), Some("Other"));
        assert_eq!(s.state, TrafficState::Complete);
        assert_eq!(s.body_bytes, 2 * payload.len() as u64, "tunnel byte counts land in body/wire size");
        assert_eq!(s.wire_bytes, 2 * payload.len() as u64);
        let detail = store.get(s.id).unwrap();
        assert!(detail.response.is_none(), "CONNECT keeps metadata only");
        assert!(detail.request.is_some());
        assert!(
            TcpListener::bind(proxy_addr).await.is_ok(),
            "proxy port released after shutdown"
        );
    }

    #[tokio::test]
    async fn proxy_blocks_metadata_and_self_loop_targets() {
        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let proxy = TrafficProxy::start(Arc::clone(&store), TrafficProxyConfig::default())
            .await
            .expect("proxy starts");
        let port = proxy.addr().port();

        let resp = send_raw(
            proxy.addr(),
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("blocked by policy"), "{resp}");

        let resp = send_raw(
            proxy.addr(),
            &format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");

        let resp = send_raw(
            proxy.addr(),
            &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        proxy.shutdown().await;

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(
            rows.len(),
            2,
            "policy-blocked request + CONNECT loop guard recorded; HTTP self-loop not: {rows:?}"
        );
        assert!(rows.iter().all(|r| r.state == TrafficState::Failed));
        assert!(rows.iter().all(|r| r.owner.as_deref() == Some("main:bash-proxy")));
        let blocked = rows
            .iter()
            .find(|r| r.url.contains("169.254.169.254"))
            .expect("blocked metadata entry");
        assert_eq!(blocked.status, Some(403));
    }

    #[test]
    fn shell_traffic_handle_respects_store_switches_and_metadata_policy() {
        let disabled = Arc::new(TrafficStore::new(TrafficConfig {
            enabled: false,
            ..TrafficConfig::default()
        }));
        assert!(ShellTraffic::from_store(disabled, Some("main"), None, None).is_none());
        let zero = Arc::new(TrafficStore::new(TrafficConfig {
            max_entries: 0,
            ..TrafficConfig::default()
        }));
        assert!(ShellTraffic::from_store(zero, Some("main"), None, None).is_none());

        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let handle = ShellTraffic::from_store(store, Some("agent-7"), Some("sess-1"), Some("proj-1"))
            .expect("enabled store yields a handle");
        assert_eq!(handle.config.owner, "agent-7:bash-proxy");
        assert_eq!(handle.config.session_id.as_deref(), Some("sess-1"));
        assert_eq!(handle.config.project_id.as_deref(), Some("proj-1"));
        assert!(!handle.config.policy.block_private, "shell proxy keeps local/private reachable");

        let policy = shell_proxy_policy();
        assert!(policy_blocks_metadata(&policy, "https://169.254.169.254:443/"));
        assert!(policy_blocks_metadata(&policy, "http://metadata.google.internal/computeMetadata/v1/"));
        assert!(!policy_blocks_metadata(&policy, "http://127.0.0.1:8080/"));

        // Scope-aware constructor attaches the policy to the proxy config.
        let scoped = ShellTraffic::from_store_with_scope(
            Arc::new(TrafficStore::new(TrafficConfig::default())),
            Some("agent-7"),
            None,
            None,
            Some(Arc::new(crate::scope::ScopePolicy {
                domains: vec!["example.com".into()],
                ..crate::scope::ScopePolicy::default()
            })),
        )
        .expect("enabled store yields a scoped handle");
        assert_eq!(
            scoped.config.scope.as_ref().map(|s| s.domains.clone()),
            Some(vec!["example.com".to_string()])
        );
        assert!(ShellTraffic::from_store(
            Arc::new(TrafficStore::new(TrafficConfig::default())),
            Some("main"),
            None,
            None
        )
        .expect("unscoped handle")
        .config
        .scope
        .is_none());
    }

    #[tokio::test]
    async fn scope_blocks_out_of_scope_http_and_connect_with_403_and_records_traffic() {
        let upstream = start_http_upstream().await;
        let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let scope = Arc::new(crate::scope::ScopePolicy {
            domains: vec!["allowed.example".into()],
            ..crate::scope::ScopePolicy::default()
        });
        let proxy = TrafficProxy::start(
            Arc::clone(&store),
            TrafficProxyConfig {
                scope: Some(Arc::clone(&scope)),
                ..TrafficProxyConfig::default()
            },
        )
        .await
        .expect("proxy starts");

        // Out-of-scope HTTP target → 403, never reaches upstream.
        let resp = send_raw(
            proxy.addr(),
            &format!("GET http://{upstream}/page HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("blocked by project scope"), "{resp}");
        assert!(resp.contains("out of scope"), "{resp}");

        // Out-of-scope CONNECT target → 403.
        let resp = send_raw(
            proxy.addr(),
            &format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("blocked by project scope"), "{resp}");
        proxy.shutdown().await;

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 2, "HTTP + CONNECT rejections recorded: {rows:?}");
        for row in &rows {
            assert_eq!(row.status, Some(403));
            assert_eq!(row.state, TrafficState::Failed);
            let detail = store.get(row.id).expect("detail recorded");
            let err = detail.error.as_deref().unwrap_or("");
            assert!(err.contains("out of scope"), "{detail:?}");
            assert!(err.contains("blocked by project scope"), "{detail:?}");
        }
        assert!(rows.iter().any(|r| r.method == "GET"));
        assert!(rows.iter().any(|r| r.method == "CONNECT"));

        // In-scope (CIDR + port) proxy forwards HTTP and tunnels CONNECT.
        let store2 = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let port = upstream.port();
        let scope2 = Arc::new(crate::scope::ScopePolicy {
            cidrs: vec!["127.0.0.0/8".into()],
            ports: vec![port],
            ..crate::scope::ScopePolicy::default()
        });
        let proxy2 = TrafficProxy::start(
            Arc::clone(&store2),
            TrafficProxyConfig { scope: Some(scope2), ..TrafficProxyConfig::default() },
        )
        .await
        .expect("proxy starts");
        let resp = send_raw(
            proxy2.addr(),
            &format!("GET http://{upstream}/page HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        // A different port is rejected by the allowed-ports list.
        let resp = send_raw(
            proxy2.addr(),
            &format!("GET http://127.0.0.1:{}/page HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", port.wrapping_add(1)),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("not in allowed ports"), "{resp}");
        proxy2.shutdown().await;
    }
}
