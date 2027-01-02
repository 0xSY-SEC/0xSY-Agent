//! Search provider trait, shared request/response types, and MCP JSON-RPC helper.

pub mod anysearch;
pub mod brave;
pub mod exa;
pub mod parallel;
pub mod searxng;
pub mod tavily;

use crate::search::query::PathFilter;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use url::Url;

pub(crate) const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Upper bound for any search provider response body (2 MiB). Provider responses are small
/// JSON/SSE payloads; a larger body is rejected as a provider error instead of being buffered.
pub(crate) const MAX_SEARCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCaps {
    pub server_side_domains: bool,
    pub server_side_recency: bool,
}

#[derive(Debug, Clone)]
pub struct SearchRequest {
    pub query: String,
    pub raw_query: String,
    pub limit: usize,
    pub recency: Option<String>,
    pub domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub path_filters: Vec<PathFilter>,
    pub exclude_path_filters: Vec<PathFilter>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub published_at: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    RateLimit,
    Quota,
    Auth,
    Server,
    Timeout,
    Network,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub kind: FailureKind,
    pub status: Option<u16>,
    pub message: String,
    pub retry_after_ms: Option<u64>,
}

impl ProviderError {
    pub fn from_status(status: u16, retry_after_header: Option<&str>, body_snippet: &str) -> Self {
        let kind = match status {
            429 => FailureKind::RateLimit,
            402 => FailureKind::Quota,
            401 | 403 => FailureKind::Auth,
            s if s >= 500 => FailureKind::Server,
            _ => FailureKind::Other,
        };
        let retry_after_ms = retry_after_header
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1000));
        let snippet = truncate_chars(body_snippet.trim(), 300);
        let message = if snippet.is_empty() {
            format!("HTTP {status}")
        } else {
            format!("HTTP {status}: {snippet}")
        };
        Self { kind, status: Some(status), message, retry_after_ms }
    }

    pub(crate) fn other(message: impl Into<String>) -> Self {
        Self { kind: FailureKind::Other, status: None, message: message.into(), retry_after_ms: None }
    }

    pub(crate) fn timeout(message: impl Into<String>) -> Self {
        Self { kind: FailureKind::Timeout, status: None, message: message.into(), retry_after_ms: None }
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProviderError {}

#[derive(Debug, Clone, Default)]
pub struct ProviderCred {
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub keyed: bool,
}

impl ProviderCred {
    pub(crate) fn non_blank_key(&self) -> Option<&str> {
        self.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
    }

    pub(crate) fn use_keyed(&self) -> bool {
        self.keyed && self.non_blank_key().is_some()
    }

    pub(crate) fn non_blank_base_url(&self) -> Option<&str> {
        self.base_url.as_deref().map(str::trim).filter(|u| !u.is_empty())
    }
}

#[async_trait::async_trait]
pub trait SearchProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn supports_free(&self) -> bool;
    fn caps(&self, keyed: bool) -> ProviderCaps;
    async fn search(
        &self,
        req: &SearchRequest,
        cred: &ProviderCred,
        client: &reqwest::Client,
    ) -> Result<Vec<RawHit>, ProviderError>;
}

pub fn default_free_providers() -> Vec<String> {
    vec!["parallel".to_string(), "anysearch".to_string(), "exa".to_string()]
}

pub fn known_provider_ids() -> &'static [&'static str] {
    &["tavily", "brave", "exa", "parallel", "searxng", "anysearch"]
}

pub fn build_domain_query(req: &SearchRequest) -> String {
    let mut parts: Vec<String> = Vec::new();
    let q = req.query.trim();
    if !q.is_empty() {
        parts.push(q.to_string());
    }
    if !req.domains.is_empty() {
        let exprs: Vec<String> = req.domains.iter().map(|d| format!("site:{d}")).collect();
        if exprs.len() == 1 {
            parts.push(exprs[0].clone());
        } else {
            parts.push(format!("({})", exprs.join(" OR ")));
        }
    }
    for pf in &req.path_filters {
        parts.push(format!("site:{}{}", pf.host, pf.path_prefix));
    }
    for d in &req.exclude_domains {
        parts.push(format!("-site:{d}"));
    }
    parts.join(" ")
}

pub(crate) fn endpoint_url(cred: &ProviderCred, default_url: &str) -> String {
    cred.non_blank_base_url().unwrap_or(default_url).to_string()
}

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

pub(crate) fn is_http_url(s: &str) -> bool {
    Url::parse(s).ok().is_some_and(|u| {
        (u.scheme() == "http" || u.scheme() == "https")
            && u.host_str().is_some_and(|h| !h.is_empty())
    })
}


pub(crate) fn url_with_query(
    endpoint: &str,
    params: &[(String, String)],
) -> Result<Url, ProviderError> {
    let mut u = Url::parse(endpoint)
        .map_err(|e| ProviderError::other(format!("invalid request URL: {e}")))?;
    {
        let mut qp = u.query_pairs_mut();
        for (k, v) in params {
            qp.append_pair(k, v);
        }
    }
    Ok(u)
}

pub(crate) fn field_str(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
}

pub(crate) fn first_non_empty(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        let s = field_str(v, k);
        if !s.is_empty() {
            return s;
        }
    }
    String::new()
}

/// Parse JSON from raw text, falling back to the first balanced-looking `{...}` span.
pub(crate) fn json_from_text(text: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
        return Some(v);
    }
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end <= start {
        return None;
    }
    serde_json::from_str::<Value>(&text[start..=end]).ok()
}

pub(crate) fn map_reqwest_err(err: reqwest::Error) -> ProviderError {
    let kind = if err.is_timeout() {
        FailureKind::Timeout
    } else if err.is_decode() {
        FailureKind::Other
    } else {
        FailureKind::Network
    };
    let status = err.status().map(|s| s.as_u16());
    let message = format!("request failed: {}", err.without_url());
    ProviderError { kind, status, message, retry_after_ms: None }
}

pub(crate) fn http_error(
    status: u16,
    retry_after: Option<&str>,
    body: &str,
    secrets: &[&str],
) -> ProviderError {
    let mut redacted = body.to_string();
    for s in secrets {
        if s.len() >= 4 {
            redacted = redacted.replace(s, "[redacted]");
        }
    }
    ProviderError::from_status(status, retry_after, &truncate_chars(&redacted, 300))
}

/// Read a response body with a hard byte limit. Checks `Content-Length` first, then streams
/// chunks so a chunked/unknown-length response cannot grow without bound.
pub(crate) async fn read_body_limited(
    mut resp: reqwest::Response,
    limit: usize,
) -> Result<String, ProviderError> {
    if let Some(len) = resp.content_length()
        && len > limit as u64
    {
        return Err(ProviderError::other(format!(
            "response body too large ({len} bytes exceeds {limit} byte limit)"
        )));
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_err)? {
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(ProviderError::other(format!(
                "response body too large (exceeds {limit} byte limit)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Check HTTP status of a response, read its body text (bounded), and convert non-2xx into
/// `ProviderError`.
pub(crate) async fn read_checked_body(
    resp: reqwest::Response,
    secrets: &[&str],
) -> Result<String, ProviderError> {
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = read_body_limited(resp, MAX_SEARCH_RESPONSE_BYTES).await?;
    if !status.is_success() {
        return Err(http_error(status.as_u16(), retry_after.as_deref(), &body, secrets));
    }
    Ok(body)
}

pub fn collect_json_candidates(body: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    let trimmed = body.trim();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
    for line in body.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("data:") {
            let r = rest.trim();
            if !r.is_empty() && r != "[DONE]" && !out.contains(&r) {
                out.push(r);
            }
        }
    }
    out
}

fn extract_content_text(result: &Value) -> (bool, String) {
    if let Some(arr) = result.get("content").and_then(|c| c.as_array()) {
        let texts: Vec<&str> = arr
            .iter()
            .filter(|item| item.get("type").and_then(|t| t.as_str()) == Some("text"))
            .filter_map(|item| item.get("text").and_then(|t| t.as_str()))
            .collect();
        (true, texts.join("\n"))
    } else if let Some(s) = result.as_str() {
        (false, s.to_string())
    } else {
        (false, result.to_string())
    }
}

pub(crate) fn parse_mcp_body(body: &str) -> Result<String, ProviderError> {
    for cand in collect_json_candidates(body) {
        let Ok(v) = serde_json::from_str::<Value>(cand) else { continue };
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| err.to_string());
            return Err(ProviderError::other(format!("MCP error: {}", truncate_chars(&msg, 400))));
        }
        if let Some(result) = v.get("result").filter(|r| !r.is_null()) {
            let is_error = result.get("isError").and_then(|b| b.as_bool()).unwrap_or(false);
            let (had_content, text) = extract_content_text(result);
            if is_error {
                let msg = if text.trim().is_empty() {
                    "MCP tool returned isError=true".to_string()
                } else {
                    truncate_chars(&text, 600)
                };
                // RPC/tool-level isError (e.g. bad arguments) is FailureKind::Other; repeated
                // Other failures still trip the breaker after two strikes in the window.
                return Err(ProviderError::other(msg));
            }
            if had_content {
                return Ok(text);
            }
            return Ok(text);
        }
    }

    if !body.trim().is_empty() {
        return Ok(body.to_string());
    }
    Err(ProviderError::other("empty MCP response body"))
}

fn search_endpoint_policy() -> crate::browser::policy::BrowserPolicyConfig {
    crate::browser::policy::BrowserPolicyConfig {
        block_private: false,
        ..Default::default()
    }
}

/// Resolve and validate a search provider endpoint: plain http(s) only, and every resolved
/// address is checked against the URL policy (cloud metadata / link-local / CGNAT are always
/// rejected; loopback/private stay allowed for self-hosted SearXNG and test mocks). DNS
/// failures fail closed; the returned addresses are pinned into the request client.
pub(crate) async fn resolve_search_endpoint(url: &str) -> Result<Vec<SocketAddr>, ProviderError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(ProviderError::other("empty provider endpoint"));
    }
    crate::browser::policy::resolve_url_for_connect_async(trimmed, &search_endpoint_policy())
        .await
        .map_err(|reason| ProviderError::other(format!("provider endpoint blocked: {reason}")))
}

/// Validate a search provider endpoint including DNS resolution (see
/// [`resolve_search_endpoint`]).
#[allow(dead_code)]
pub(crate) async fn validate_search_endpoint(url: &str) -> Result<(), ProviderError> {
    resolve_search_endpoint(url).await.map(|_| ())
}

/// Build a search client pinned to the validated addresses for `endpoint` and never using
/// environment proxies (DNS-rebinding / proxy-bypass protection).
pub(crate) fn build_pinned_search_client(
    endpoint: &str,
    addrs: &[SocketAddr],
) -> Result<reqwest::Client, ProviderError> {
    let url = Url::parse(endpoint.trim())
        .map_err(|err| ProviderError::other(format!("invalid provider endpoint URL: {err}")))?;
    let mut builder = reqwest::Client::builder()
        .user_agent(BROWSER_UA)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if let Some(host) = url.host_str().filter(|h| h.parse::<IpAddr>().is_err())
        && !addrs.is_empty()
    {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder.build().map_err(|err| {
        ProviderError::other(format!(
            "failed to build pinned provider client: {}",
            err.without_url()
        ))
    })
}

pub async fn mcp_call(
    client: &reqwest::Client,
    endpoint: &str,
    tool: &str,
    args: Value,
    timeout_dur: Duration,
) -> Result<String, ProviderError> {
    let addrs = resolve_search_endpoint(endpoint).await?;
    let parsed = Url::parse(endpoint.trim())
        .map_err(|err| ProviderError::other(format!("invalid provider endpoint URL: {err}")))?;
    let host_is_ip = parsed.host_str().is_some_and(|h| h.parse::<IpAddr>().is_ok());
    let pinned = if host_is_ip {
        None
    } else {
        Some(build_pinned_search_client(endpoint, &addrs)?)
    };
    let request_client = pinned.as_ref().unwrap_or(client);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": args }
    });

    let work = async {
        let resp = request_client
            .post(endpoint)
            .header(reqwest::header::ACCEPT, "application/json, text/event-stream")
            .header(reqwest::header::USER_AGENT, BROWSER_UA)
            .json(&body)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = read_body_limited(resp, MAX_SEARCH_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(ProviderError::from_status(status.as_u16(), retry_after.as_deref(), &text));
        }
        parse_mcp_body(&text)
    };

    match tokio::time::timeout(timeout_dur, work).await {
        Ok(res) => res,
        Err(_) => Err(ProviderError::timeout(format!(
            "MCP request timed out after {}ms",
            timeout_dur.as_millis()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_query_building() {
        let req = SearchRequest {
            query: "rust".into(),
            raw_query: "rust".into(),
            limit: 10,
            recency: None,
            domains: vec!["a.com".into(), "b.com".into()],
            exclude_domains: vec!["csdn.net".into()],
            path_filters: vec![PathFilter { host: "docs.rs".into(), path_prefix: "/tokio".into() }],
            exclude_path_filters: vec![],
        };
        let q = build_domain_query(&req);
        assert!(q.starts_with("rust (site:a.com OR site:b.com)"));
        assert!(q.contains("site:docs.rs/tokio"));
        assert!(q.contains("-site:csdn.net"));

        let only_site = SearchRequest { query: "".into(), path_filters: vec![], ..req };
        assert_eq!(build_domain_query(&only_site), "(site:a.com OR site:b.com) -site:csdn.net");
    }

    #[test]
    fn error_status_mapping_and_display() {
        assert_eq!(ProviderError::from_status(429, Some("60"), "too many").kind, FailureKind::RateLimit);
        assert_eq!(ProviderError::from_status(429, Some("60"), "x").retry_after_ms, Some(60_000));
        assert_eq!(ProviderError::from_status(402, None, "").kind, FailureKind::Quota);
        assert_eq!(ProviderError::from_status(401, None, "").kind, FailureKind::Auth);
        assert_eq!(ProviderError::from_status(403, None, "").kind, FailureKind::Auth);
        assert_eq!(ProviderError::from_status(503, None, "").kind, FailureKind::Server);
        assert_eq!(ProviderError::from_status(400, None, "").kind, FailureKind::Other);
        let long = "x".repeat(1000);
        assert!(ProviderError::from_status(500, None, &long).message.chars().count() <= 320);
    }

    #[test]
    fn mcp_error_and_is_error_are_kind_other() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"missing objective param\"}]}}\n\ndata: {\"ignored\":1}\n";
        let err = parse_mcp_body(sse).unwrap_err();
        assert_eq!(err.kind, FailureKind::Other);
        assert!(err.message.contains("missing objective param"));

        let rpc_err = "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32602,\"message\":\"bad params\"}}";
        let err2 = parse_mcp_body(rpc_err).unwrap_err();
        assert_eq!(err2.kind, FailureKind::Other);
        assert!(err2.message.contains("bad params"));

        let multi = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"results\\\":\"},{\"type\":\"text\",\"text\":\"[]}\"}]}}\n";
        let joined = parse_mcp_body(multi).unwrap();
        assert_eq!(json_from_text(&joined), Some(json!({"results": []})));
    }

    async fn chunked_server_response(raw: &'static [u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(raw).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}/")
    }

    #[tokio::test]
    async fn read_body_limited_enforces_limit_across_chunks() {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 8 + 8 bytes = exactly the 16-byte limit: accepted.
        let under = chunked_server_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n12345678\r\n8\r\nabcdefgh\r\n0\r\n\r\n",
        )
        .await;
        let resp = client.get(&under).send().await.unwrap();
        let text = read_body_limited(resp, 16).await.unwrap();
        assert_eq!(text, "12345678abcdefgh");

        // 9 + 8 bytes = 17 > 16: rejected while streaming (no Content-Length).
        let over = chunked_server_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\n123456789\r\n8\r\nabcdefgh\r\n0\r\n\r\n",
        )
        .await;
        let resp = client.get(&over).send().await.unwrap();
        assert!(resp.content_length().is_none());
        let err = read_body_limited(resp, 16).await.unwrap_err();
        assert!(err.message.contains("response body too large"), "{}", err.message);
    }
}
