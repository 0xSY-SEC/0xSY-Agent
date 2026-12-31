//! Repeater replay engine (`POST /api/traffic/replay` and `traffic_replay` tool share this).
//!
//! Supports two transports:
//! * `"reqwest"` (default): direct HTTP request from Rust with timeout (default 15000 ms),
//!   optional `follow_redirects` (default false), optional `insecure_tls` (default false).
//!   Redirects are followed manually hop-by-hop (max 10) and every hop target is re-validated
//!   against the same SSRF/domain policy as the initial URL before any request is sent.
//! * `"browser"`: executes an in-page `fetch(url, {method, headers, body, credentials:"include"})`
//!   on the target pool instance's page via sidecar `act` `evaluate_js` (inherits browser cookies).
//!   The in-page fetch uses `redirect: "manual"` and rejects redirect responses: the browser
//!   cannot expose redirect targets for per-hop policy checks, so redirects must use `"reqwest"`.
//!
//! Explicit `body` strings may carry `body_encoding: "base64"` (or `is_base64: true`) to be
//! decoded to raw bytes before sending; omitted `body` inherits the captured request body
//! (preserving its original text/base64 encoding).
//!
//! Every successful upstream response (any HTTP status code, including 4xx/5xx) returns HTTP 200
//! to callers and stores a new `source: "repeater"` entry in `TrafficStore` (emitting SSE `new`).
//! Errors: SSRF / policy rejection -> 403, invalid params -> 400, missing `id` -> 404, upstream
//! connection failure / in-page fetch rejection / unparseable result -> 502.

use super::{
    BodyEncoding, NewTrafficExchange, TrafficBody, TrafficState, TrafficStore, base64_decode,
    base64_encode, build_body_for_limit, is_textual_mime,
};
use crate::browser::policy::{
    BrowserPolicyConfig, check_url_policy_async, parse_url_parts, resolve_url_policy_async,
};
use crate::browser::pool::BrowserPool;
use crate::scope::ScopePolicy;
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

/// Caller identity enforced by the replay engine, injected from the tool/HTTP layer and never
/// derived from model-controlled input fields (which could name another project/session).
#[derive(Debug, Clone, Default)]
pub struct ReplayCaller {
    /// Owning project of the caller; acts as an un-overridable authorization scope.
    pub project_id: Option<String>,
    /// Caller session used to pick a browser instance for `via:"browser"` (never another
    /// session's instance, and never the global most-recent instance).
    pub session_id: Option<String>,
    /// Caller agent id (`main` or a subagent id), used as the isolated browser tab owner.
    pub owner: Option<String>,
}

pub const DEFAULT_REPLAY_TIMEOUT_MS: u64 = 15_000;
/// Maximum redirect hops followed by the manual reqwest redirect loop.
pub const MAX_REPLAY_REDIRECTS: usize = 10;
/// Upper bound on response bytes buffered in memory before the store's own cap is applied.
const MAX_REPLAY_READ_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayError {
    pub status: u16,
    pub message: String,
}

impl ReplayError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self { status: 400, message: msg.into() }
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self { status: 403, message: msg.into() }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self { status: 404, message: msg.into() }
    }
    pub fn bad_gateway(msg: impl Into<String>) -> Self {
        Self { status: 502, message: msg.into() }
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self { status: 500, message: msg.into() }
    }
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Whether an HTTP method is non-destructive for SRC probing (`GET`, `HEAD`, `OPTIONS`).
/// Method names are compared case-insensitively after trimming.
pub fn is_safe_probe_method(method: &str) -> bool {
    matches!(method.trim().to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS")
}

#[derive(Debug, Clone, Default)]
pub struct ReplayInput {    pub id: Option<u64>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub headers: Option<BTreeMap<String, String>>,
    /// `None` = field omitted (use original request body when `id` given); `Some(None)` = explicit null.
    pub body: Option<Option<String>>,
    /// Encoding of an explicit `body` string (`text` default, or `base64`).
    pub body_encoding: BodyEncoding,
    pub follow_redirects: bool,
    pub timeout_ms: u64,
    pub insecure_tls: bool,
    pub session_id: Option<String>,
    pub browser_session: Option<String>,
    /// Owning project id for the recorded replay entry (`None` = inherit/derive at call site).
    pub project_id: Option<String>,
    /// Owner / caller id for the recorded replay entry (`None` = inherit from original entry).
    pub owner: Option<String>,
    pub via: String,
}

/// Parse a JSON body into `ReplayInput`, returning 400 `ReplayError` on invalid types/values.
pub fn parse_replay_input(value: &Value) -> Result<ReplayInput, ReplayError> {
    let obj = value
        .as_object()
        .ok_or_else(|| ReplayError::bad_request("replay body must be a JSON object"))?;

    let id = match obj.get("id").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| ReplayError::bad_request("`id` must be a non-negative integer"))?,
        ),
    };
    let method = match obj.get("method").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(ReplayError::bad_request("`method` must be a string")),
    };
    let url = match obj.get("url").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(ReplayError::bad_request("`url` must be a string")),
    };
    let headers = match obj.get("headers").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::Object(map)) => {
            let mut h = BTreeMap::new();
            for (k, val) in map {
                let v = match val {
                    Value::String(s) => s.clone(),
                    Value::Bool(b) => b.to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => return Err(ReplayError::bad_request(format!("header `{k}` value must be a string"))),
                };
                h.insert(k.clone(), v);
            }
            Some(h)
        }
        Some(_) => return Err(ReplayError::bad_request("`headers` must be an object of string values")),
    };
    let body = match obj.get("body") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(Some(s.clone())),
        Some(_) => return Err(ReplayError::bad_request("`body` must be a string or null")),
    };
    // Explicit body encoding: `body_encoding: "text"|"base64"` (primary) or `is_base64: bool`
    // alias. Only applies to an explicit `body`; omitted `body` inherits the captured encoding.
    let body_encoding = {
        let explicit = match obj.get("body_encoding").filter(|v| !v.is_null()) {
            None => None,
            Some(Value::String(s)) if s.eq_ignore_ascii_case("text") => Some(BodyEncoding::Text),
            Some(Value::String(s)) if s.eq_ignore_ascii_case("base64") => Some(BodyEncoding::Base64),
            Some(Value::String(other)) => {
                return Err(ReplayError::bad_request(format!(
                    "invalid `body_encoding` `{other}` (expected \"text\" or \"base64\")"
                )));
            }
            Some(_) => {
                return Err(ReplayError::bad_request(
                    "`body_encoding` must be \"text\" or \"base64\"",
                ));
            }
        };
        let is_base64 = match obj.get("is_base64").filter(|v| !v.is_null()) {
            None => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => return Err(ReplayError::bad_request("`is_base64` must be a boolean")),
        };
        if let (Some(enc), Some(flag)) = (explicit, is_base64)
            && (enc == BodyEncoding::Base64) != flag
        {
            return Err(ReplayError::bad_request(
                "`body_encoding` and `is_base64` disagree (base64 vs text)",
            ));
        }
        explicit.unwrap_or(if is_base64 == Some(true) {
            BodyEncoding::Base64
        } else {
            BodyEncoding::Text
        })
    };
    let bool_field = |name: &str, default: bool| -> Result<bool, ReplayError> {
        match obj.get(name).filter(|v| !v.is_null()) {
            None => Ok(default),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(ReplayError::bad_request(format!("`{name}` must be a boolean"))),
        }
    };
    let follow_redirects = bool_field("follow_redirects", false)?;
    let insecure_tls = bool_field("insecure_tls", false)?;
    let timeout_ms = match obj.get("timeout_ms").filter(|v| !v.is_null()) {
        None => DEFAULT_REPLAY_TIMEOUT_MS,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| ReplayError::bad_request("`timeout_ms` must be a positive integer"))?;
            if n == 0 {
                return Err(ReplayError::bad_request("`timeout_ms` must be >= 1"));
            }
            n.clamp(50, 120_000)
        }
    };
    let session_id = match obj.get("session_id").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::String(_)) => None,
        Some(_) => return Err(ReplayError::bad_request("`session_id` must be a string")),
    };
    let browser_session = match obj.get("browser_session").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::String(_)) => None,
        Some(_) => return Err(ReplayError::bad_request("`browser_session` must be a string")),
    };
    let project_id = match obj.get("project_id").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::String(_)) => None,
        Some(_) => return Err(ReplayError::bad_request("`project_id` must be a string")),
    };
    let owner = match obj.get("owner").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::String(_)) => None,
        Some(_) => return Err(ReplayError::bad_request("`owner` must be a string")),
    };
    let via = match obj.get("via").filter(|v| !v.is_null()) {
        None => "reqwest".to_string(),
        Some(Value::String(s)) if s == "reqwest" || s == "browser" => s.clone(),
        Some(Value::String(other)) => {
            return Err(ReplayError::bad_request(format!(
                "invalid `via` `{other}` (expected \"reqwest\" or \"browser\")"
            )));
        }
        Some(_) => return Err(ReplayError::bad_request("`via` must be a string")),
    };

    Ok(ReplayInput {
        id,
        method,
        url,
        headers,
        body,
        body_encoding,
        follow_redirects,
        timeout_ms,
        insecure_tls,
        session_id,
        browser_session,
        project_id,
        owner,
        via,
    })
}

#[derive(Debug)]
pub struct ReplaySuccess {
    pub entry_id: u64,
    pub replayed_from: Option<u64>,
    pub response_json: Value,
    /// Upstream HTTP status code (any status, including 4xx/5xx).
    pub status: u16,
    /// Full decoded response body length (before capture truncation).
    pub body_bytes: u64,
    /// Lowercase hex SHA-256 of the decoded response body (used by batch soft-404 detection).
    pub body_sha256: String,
    /// Content-Type without parameters (`text/html`, `application/json`, ...).
    pub mime: Option<String>,
    /// `Location` response header (3xx redirects are not followed by batch probing).
    pub location: Option<String>,
    /// Upstream request duration in milliseconds.
    pub duration_ms: f64,
}

impl ReplaySuccess {
    pub fn to_json(&self) -> Value {
        json!({
            "entry_id": self.entry_id,
            "replayed_from": self.replayed_from,
            "response": self.response_json,
        })
    }
}

#[derive(Debug, Clone)]
struct ResolvedBody {
    bytes: Vec<u8>,
    /// `Base64` for binary/multipart payloads inherited from captured base64 bodies; `Text` otherwise.
    encoding: BodyEncoding,
}

fn is_multipart_headers(headers: &BTreeMap<String, String>) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("multipart")
    })
}

/// Parsed numeric `Content-Length` header of a captured request, if any.
fn content_length_header(body: &TrafficBody) -> Option<usize> {
    body.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
}

/// Resolve the request body inherited from a captured original request (raw bytes preserved).
fn inherited_body(orig: &TrafficBody) -> Result<Option<ResolvedBody>, ReplayError> {
    if orig.body_partial {
        return Err(ReplayError::bad_request(
            "original request body is incomplete (some bytes, e.g. multipart file content, were not captured); cannot replay unchanged; provide explicit `body`",
        ));
    }
    let Some(text) = orig.body.as_deref() else {
        if orig.body_unavailable {
            return Err(ReplayError::bad_request(
                "original request body unavailable (captured without postData); cannot replay unchanged; provide explicit `body`",
            ));
        }
        if orig.body_truncated {
            return Err(ReplayError::bad_request(
                "original request body was truncated; provide explicit `body`",
            ));
        }
        return Ok(None);
    };
    if orig.body_truncated {
        return Err(ReplayError::bad_request(
            "original request body was truncated; provide explicit `body`",
        ));
    }
    if orig.body_encoding == BodyEncoding::Base64 || is_multipart_headers(&orig.headers) {
        match base64_decode(text) {
            Ok(bytes) => Ok(Some(ResolvedBody { bytes, encoding: BodyEncoding::Base64 })),
            Err(e) if orig.body_encoding == BodyEncoding::Base64 => Err(ReplayError::bad_request(
                format!("original request body is not valid base64 ({e}); provide explicit `body`"),
            )),
            Err(_) => Ok(Some(ResolvedBody {
                bytes: text.as_bytes().to_vec(),
                encoding: BodyEncoding::Text,
            })),
        }
    } else {
        Ok(Some(ResolvedBody {
            bytes: text.as_bytes().to_vec(),
            encoding: BodyEncoding::Text,
        }))
    }
}

#[derive(Debug)]
struct ResolvedReplay {
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body: Option<ResolvedBody>,
    follow_redirects: bool,
    timeout_ms: u64,
    insecure_tls: bool,
    session_id: Option<String>,
    browser_session: Option<String>,
    project_id: Option<String>,
    owner: Option<String>,
    /// Caller scope used for authorization and browser instance selection (separate from the
    /// attribution fields above, which may inherit from the original entry).
    caller_project_id: Option<String>,
    caller_session_id: Option<String>,
    caller_owner: Option<String>,
    via: String,
    replayed_from: Option<u64>,
}

fn resolve_input(
    input: &ReplayInput,
    store: &TrafficStore,
    caller: &ReplayCaller,
) -> Result<ResolvedReplay, ReplayError> {
    let orig = match input.id {
        Some(id) => Some(
            store
                .get(id)
                .ok_or_else(|| ReplayError::not_found("traffic entry not found"))?,
        ),
        None => None,
    };
    let caller_project = caller
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string);
    // Cross-project isolation is governed exclusively by the caller's project scope (never by
    // model-controlled `input.project_id`). A project-scoped caller may only replay entries owned
    // by the same project; unattributed entries are rejected too (they could be another
    // project's capture that was never tagged).
    if let (Some(entry), Some(req_project)) = (orig.as_ref(), caller_project.as_deref()) {
        match entry
            .summary
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            Some(orig_project) if orig_project == req_project => {}
            Some(orig_project) => {
                return Err(ReplayError::forbidden(format!(
                    "cross-project traffic access denied: entry {} belongs to project `{orig_project}`",
                    entry.summary.id
                )));
            }
            None => {
                return Err(ReplayError::forbidden(format!(
                    "cross-project traffic access denied: entry {} is unattributed and cannot be replayed from project `{req_project}`",
                    entry.summary.id
                )));
            }
        }
    }

    let url = match input.url.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(u) => u.to_string(),
        None => match orig.as_ref().map(|d| d.summary.url.clone()).filter(|u| !u.is_empty()) {
            Some(u) => u,
            None => return Err(ReplayError::bad_request("`url` is required when `id` is omitted")),
        },
    };
    parse_url_parts(&url).map_err(|e| ReplayError::bad_request(format!("invalid `url`: {e}")))?;

    let raw_method = match input.method.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => m.to_string(),
        None => match orig.as_ref() {
            Some(d) if !d.summary.method.is_empty() && d.summary.method != "WS" => d.summary.method.clone(),
            _ => "GET".to_string(),
        },
    };
    reqwest::Method::from_bytes(raw_method.as_bytes())
        .map_err(|_| ReplayError::bad_request(format!("invalid HTTP `method` `{raw_method}`")))?;
    let method = raw_method.to_ascii_uppercase();

    let mut headers = match &input.headers {
        Some(h) => h.clone(),
        None => orig
            .as_ref()
            .and_then(|d| d.request.as_ref())
            .map(|r| r.headers.clone())
            .unwrap_or_default(),
    };
    // Validate header names and values up front -> 400 on bad header syntax.
    for (k, v) in &headers {
        reqwest::header::HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| ReplayError::bad_request(format!("invalid header name `{k}`")))?;
        reqwest::header::HeaderValue::from_str(v)
            .map_err(|_| ReplayError::bad_request(format!("invalid value for header `{k}`")))?;
    }

    // Explicit `body` (including explicit `null`) overrides the captured body.
    let body_overridden = input.body.is_some();
    let body = match &input.body {
        Some(b) => match b {
            None => None,
            Some(s) if input.body_encoding == BodyEncoding::Base64 => {
                let bytes = base64_decode(s).map_err(|e| {
                    ReplayError::bad_request(format!("`body` is not valid base64: {e}"))
                })?;
                Some(ResolvedBody { bytes, encoding: BodyEncoding::Base64 })
            }
            Some(s) => Some(ResolvedBody {
                bytes: s.as_bytes().to_vec(),
                encoding: BodyEncoding::Text,
            }),
        },
        None => match orig.as_ref().and_then(|d| d.request.as_ref()) {
            Some(r) => inherited_body(r)?,
            None => None,
        },
    };
    // Reject an inherited captured body that disagrees with the original request's
    // Content-Length (incomplete capture, e.g. multipart file content omitted, or an old
    // record persisted before `body_partial`). Explicit `body` overrides stay allowed; a stale
    // Content-Length is dropped below when it does not match the override bytes.
    if !body_overridden
        && let Some(r) = orig.as_ref().and_then(|d| d.request.as_ref())
        && let Some(declared) = content_length_header(r)
    {
        let captured_len = body.as_ref().map(|b| b.bytes.len()).unwrap_or(0);
        if declared != captured_len {
            return Err(ReplayError::bad_request(format!(
                "original request body is incomplete: captured {captured_len} bytes but Content-Length is {declared}; cannot replay unchanged; provide explicit `body`"
            )));
        }
    }
    // Drop a stale Content-Length that no longer matches the raw body bytes (e.g. body override).
    let body_len = body.as_ref().map(|b| b.bytes.len()).unwrap_or(0);
    let stale_content_lengths: Vec<String> = headers
        .iter()
        .filter(|(k, v)| {
            k.eq_ignore_ascii_case("content-length") && v.trim().parse::<usize>().ok() != Some(body_len)
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in stale_content_lengths {
        headers.remove(&key);
    }
    let caller_session = caller
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let caller_owner = caller
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    // Attribution: caller scope wins, then explicit input, then the original entry.
    let session_id = caller_session
        .clone()
        .or_else(|| input.session_id.clone())
        .or_else(|| orig.as_ref().and_then(|d| d.summary.session_id.clone()));
    let project_id = caller_project
        .clone()
        .or_else(|| input.project_id.clone())
        .or_else(|| orig.as_ref().and_then(|d| d.summary.project_id.clone()));
    let owner = caller_owner
        .clone()
        .or_else(|| input.owner.clone())
        .or_else(|| orig.as_ref().and_then(|d| d.summary.owner.clone()));

    Ok(ResolvedReplay {
        method,
        url,
        headers,
        body,
        follow_redirects: input.follow_redirects,
        timeout_ms: input.timeout_ms,
        insecure_tls: input.insecure_tls,
        session_id,
        browser_session: input.browser_session.clone(),
        project_id,
        owner,
        caller_project_id: caller_project,
        caller_session_id: caller_session,
        caller_owner,
        via: input.via.clone(),
        replayed_from: orig.as_ref().map(|d| d.summary.id),
    })
}

fn bytes_to_text_or_base64(bytes: &[u8], mime: Option<&str>) -> (String, BodyEncoding) {
    if is_textual_mime(mime) || std::str::from_utf8(bytes).is_ok() {
        (String::from_utf8_lossy(bytes).into_owned(), BodyEncoding::Text)
    } else {
        (base64_encode(bytes), BodyEncoding::Base64)
    }
}

/// Build the recorded request `TrafficBody` from resolved raw bytes, preserving binary encoding.
fn build_replay_request_body(
    headers: &BTreeMap<String, String>,
    body: Option<&ResolvedBody>,
    max_body: usize,
) -> TrafficBody {
    match body {
        None => build_body_for_limit(headers.clone(), None, BodyEncoding::Text, false, false, false, max_body),
        Some(b) if b.encoding == BodyEncoding::Base64 => build_body_for_limit(
            headers.clone(),
            Some(base64_encode(&b.bytes)),
            BodyEncoding::Base64,
            false,
            false,
            false,
            max_body,
        ),
        Some(b) => build_body_for_limit(
            headers.clone(),
            Some(String::from_utf8_lossy(&b.bytes).into_owned()),
            BodyEncoding::Text,
            false,
            false,
            false,
            max_body,
        ),
    }
}

fn make_response_json(
    status: u16,
    status_text: &str,
    headers: &BTreeMap<String, String>,
    body: &TrafficBody,
    duration_ms: f64,
) -> Value {
    json!({
        "status": status,
        "status_text": status_text,
        "headers": headers,
        "body": body.body.clone(),
        "body_encoding": body.body_encoding.as_str(),
        "body_truncated": body.body_truncated,
        "duration_ms": duration_ms,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// How an executed replay is recorded in the traffic store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordMode {
    /// Normal single replay: `source: "repeater"` via `record_replay_with_owner`.
    Repeater,
    /// Batch path probe: `source: "path_probe"` via `record_exchange`.
    PathProbe,
}

/// Execute a replay via `pool` (uses `pool.traffic_store()`, `pool.policy_config()` and browser
/// instances for `via:"browser"`).
///
/// `caller` carries the trusted caller identity (project/session/owner) injected by the tool or
/// HTTP layer; cross-project and browser-instance isolation are enforced against it.
pub async fn execute_replay(
    pool: &Arc<BrowserPool>,
    input: &ReplayInput,
    caller: &ReplayCaller,
) -> Result<ReplaySuccess, ReplayError> {
    execute_replay_impl(pool, input, caller, None, RecordMode::Repeater).await
}

/// Like [`execute_replay`], but additionally enforces the project/session [`ScopePolicy`] hard
/// gate on the resolved URL (and on every redirect hop when `follow_redirects` is true). A scope
/// violation returns a 403 `ReplayError` with an `out of scope` message before any request is
/// sent.
pub async fn execute_replay_with_scope(
    pool: &Arc<BrowserPool>,
    input: &ReplayInput,
    caller: &ReplayCaller,
    scope: Option<&ScopePolicy>,
) -> Result<ReplaySuccess, ReplayError> {
    execute_replay_impl(pool, input, caller, scope, RecordMode::Repeater).await
}

async fn execute_replay_impl(
    pool: &Arc<BrowserPool>,
    input: &ReplayInput,
    caller: &ReplayCaller,
    scope: Option<&ScopePolicy>,
    record_mode: RecordMode,
) -> Result<ReplaySuccess, ReplayError> {
    let store = pool.traffic_store();
    let resolved = resolve_input(input, &store, caller)?;

    // SSRF / domain policy check before any outbound request (403 on rejection). Parse through
    // the WHATWG URL parser first so host normalization (backslashes, userinfo, IDNA, ports)
    // matches what reqwest/the browser will actually connect to.
    let normalized_url = reqwest::Url::parse(resolved.url.trim())
        .map_err(|e| ReplayError::bad_request(format!("invalid `url`: {e}")))?;
    if let Some(scope) = scope {
        // Check the raw resolved URL (ScopePolicy rejects backslashes outright) after the
        // cross-project/entry authorization checks in `resolve_input`.
        scope
            .check_url(resolved.url.trim())
            .map_err(|e| ReplayError::forbidden(e.to_string()))?;
    }
    let policy = pool.policy_config();
    check_url_policy_async(normalized_url.as_str(), &policy)
        .await
        .map_err(|reason| ReplayError::forbidden(format!("blocked by policy: {reason}")))?;

    match resolved.via.as_str() {
        "reqwest" => execute_reqwest(pool, resolved, scope, record_mode).await,
        "browser" => execute_in_browser(pool, resolved, scope).await,
        other => Err(ReplayError::bad_request(format!("unsupported `via` `{other}`"))),
    }
}

fn remove_header_ci(headers: &mut BTreeMap<String, String>, name: &str) {
    let keys: Vec<String> = headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .collect();
    for key in keys {
        headers.remove(&key);
    }
}

fn origin_key(url: &reqwest::Url) -> (String, String, Option<u16>) {
    (
        url.scheme().to_string(),
        url.host_str().unwrap_or("").to_ascii_lowercase(),
        url.port_or_known_default(),
    )
}

/// Resolve a redirect `Location` against the current URL and run the full SSRF/domain policy
/// check on the resulting target before any request is sent to it.
async fn validate_redirect_target(
    current: &reqwest::Url,
    location: &str,
    policy: &BrowserPolicyConfig,
) -> Result<reqwest::Url, ReplayError> {
    let next = current.join(location).map_err(|e| {
        ReplayError::bad_gateway(format!("invalid redirect location `{location}`: {e}"))
    })?;
    if !matches!(next.scheme(), "http" | "https") {
        return Err(ReplayError::forbidden(format!(
            "blocked by policy: redirect to unsupported scheme `{}`",
            next.scheme()
        )));
    }
    check_url_policy_async(next.as_str(), policy)
        .await
        .map_err(|reason| ReplayError::forbidden(format!("blocked by policy on redirect: {reason}")))?;
    Ok(next)
}

fn build_replay_client(
    insecure_tls: bool,
    timeout_ms: u64,
    pins: &[(String, Vec<SocketAddr>)],
) -> Result<reqwest::Client, ReplayError> {
    // Always disable reqwest's automatic redirects: redirects are followed manually below so
    // every hop target is re-validated against the SSRF/domain policy.
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms))
        .no_proxy();
    if insecure_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }
    // Pin each hostname to the exact addresses already validated by the policy, so the connection
    // cannot be re-pointed by a second DNS lookup (DNS rebinding TOCTOU).
    for (host, addrs) in pins {
        if !addrs.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder
        .build()
        .map_err(|e| ReplayError::internal(format!("failed to build HTTP client: {e}")))
}

async fn execute_reqwest(
    pool: &Arc<BrowserPool>,
    resolved: ResolvedReplay,
    scope: Option<&ScopePolicy>,
    record_mode: RecordMode,
) -> Result<ReplaySuccess, ReplayError> {
    let policy = pool.policy_config();
    let deadline = Instant::now() + Duration::from_millis(resolved.timeout_ms);
    let mut current_url = reqwest::Url::parse(resolved.url.trim())
        .map_err(|e| ReplayError::bad_request(format!("invalid `url`: {e}")))?;
    let mut pins: Vec<(String, Vec<SocketAddr>)> = Vec::new();
    // Always fail closed on DNS errors/timeouts and pin the validated addresses so reqwest
    // cannot perform a second, unchecked DNS lookup (P2-32 / DNS rebinding TOCTOU). This must
    // not depend on `block_private`: even with private ranges allowed, a failed lookup must
    // never fall through to reqwest's own resolver.
    let initial_addrs = resolve_url_policy_async(current_url.as_str(), &policy, true)
        .await
        .map_err(|reason| ReplayError::forbidden(format!("blocked by policy: {reason}")))?;
    if let Some(host) = current_url.host_str() {
        if host.parse::<IpAddr>().is_err() && initial_addrs.is_empty() {
            return Err(ReplayError::forbidden(format!(
                "blocked by policy: DNS resolution returned no addresses for host `{host}`"
            )));
        }
        if !initial_addrs.is_empty() {
            pins.push((host.to_string(), initial_addrs));
        }
    }
    let mut client = build_replay_client(resolved.insecure_tls, resolved.timeout_ms, &pins)?;
    let mut current_method = reqwest::Method::from_bytes(resolved.method.as_bytes())
        .map_err(|_| ReplayError::bad_request("invalid HTTP method"))?;
    let mut current_headers = resolved.headers.clone();
    let mut current_body: Option<Vec<u8>> = resolved.body.as_ref().map(|b| b.bytes.clone());
    let mut redirects = 0usize;

    let start = Instant::now();
    let resp = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReplayError::bad_gateway("upstream request timed out".to_string()));
        }
        let mut req_builder = client
            .request(current_method.clone(), current_url.clone())
            .timeout(remaining);
        for (k, v) in &current_headers {
            let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| ReplayError::bad_request(format!("invalid header name `{k}`")))?;
            let val = reqwest::header::HeaderValue::from_str(v)
                .map_err(|_| ReplayError::bad_request(format!("invalid header value for `{k}`")))?;
            req_builder = req_builder.header(name, val);
        }
        if let Some(b) = &current_body {
            req_builder = req_builder.body(b.clone());
        }
        let resp = req_builder
            .send()
            .await
            .map_err(|e| ReplayError::bad_gateway(format!("upstream request failed: {e}")))?;
        let status = resp.status();
        let is_redirect = matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308);
        if resolved.follow_redirects && is_redirect {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(location) = location {
                if redirects >= MAX_REPLAY_REDIRECTS {
                    return Err(ReplayError::bad_gateway(format!(
                        "too many redirects (max {MAX_REPLAY_REDIRECTS})"
                    )));
                }
                let next_url = validate_redirect_target(&current_url, &location, &policy).await?;
                if let Some(scope) = scope
                    && let Err(e) = scope.check_url(next_url.as_str())
                {
                    return Err(ReplayError::forbidden(format!(
                        "out of scope on redirect: {e}"
                    )));
                }
                // Resolve + pin the redirect target too (fail-closed DNS from the same strict
                // policy pass that cleared the hop).
                let next_addrs = resolve_url_policy_async(next_url.as_str(), &policy, true)
                    .await
                    .map_err(|reason| {
                        ReplayError::forbidden(format!("blocked by policy on redirect: {reason}"))
                    })?;
                if let Some(next_host) = next_url.host_str() {
                    if next_host.parse::<IpAddr>().is_err() && next_addrs.is_empty() {
                        return Err(ReplayError::forbidden(format!(
                            "blocked by policy on redirect: DNS resolution returned no addresses for host `{next_host}`"
                        )));
                    }
                    if !next_addrs.is_empty() {
                        pins.retain(|(h, _)| !h.eq_ignore_ascii_case(next_host));
                        pins.push((next_host.to_string(), next_addrs));
                        client = build_replay_client(
                            resolved.insecure_tls,
                            resolved.timeout_ms,
                            &pins,
                        )?;
                    }
                }
                // Standard redirect semantics: 307/308 preserve method + body; 303 switches to
                // GET (except HEAD); 301/302 switch POST to GET.
                let code = status.as_u16();
                let mut drop_body = false;
                if code == 303 {
                    if current_method != reqwest::Method::HEAD {
                        current_method = reqwest::Method::GET;
                    }
                    drop_body = true;
                } else if (code == 301 || code == 302) && current_method == reqwest::Method::POST {
                    current_method = reqwest::Method::GET;
                    drop_body = true;
                }
                if drop_body {
                    current_body = None;
                    for h in [
                        "content-length",
                        "content-type",
                        "transfer-encoding",
                        "content-encoding",
                        "expect",
                    ] {
                        remove_header_ci(&mut current_headers, h);
                    }
                }
                // Recompute Host for the new target; never forward credentials cross-origin.
                remove_header_ci(&mut current_headers, "host");
                if origin_key(&next_url) != origin_key(&current_url) {
                    for h in ["authorization", "cookie", "proxy-authorization"] {
                        remove_header_ci(&mut current_headers, h);
                    }
                }
                current_url = next_url;
                redirects += 1;
                continue;
            }
        }
        break resp;
    };

    let status = resp.status().as_u16();
    let status_text = resp
        .status()
        .canonical_reason()
        .unwrap_or("")
        .to_string();
    let mut resp_headers = BTreeMap::new();
    for (k, v) in resp.headers().iter() {
        let key = k.as_str().to_string();
        let val = String::from_utf8_lossy(v.as_bytes()).into_owned();
        resp_headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    let content_type = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let mime_summary = content_type
        .as_deref()
        .map(|ct| ct.split(';').next().unwrap_or(ct).trim().to_string());

    // Read body bytes with bounded memory (up to MAX_REPLAY_READ_BYTES).
    let mut resp = resp;
    let mut bytes: Vec<u8> = Vec::new();
    let mut overflowed = false;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining_cap = MAX_REPLAY_READ_BYTES.saturating_sub(bytes.len());
                if chunk.len() > remaining_cap {
                    bytes.extend_from_slice(&chunk[..remaining_cap]);
                    overflowed = true;
                    break;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                return Err(ReplayError::bad_gateway(format!("failed to read upstream response body: {e}")));
            }
        }
    }
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    let full_body_bytes = bytes.len() as u64;
    let body_sha256 = sha256_hex(&bytes);
    let (body_text, enc) = bytes_to_text_or_base64(&bytes, content_type.as_deref());
    let max_body = pool.traffic_store().config().max_body_bytes;
    let resp_body = build_body_for_limit(
        resp_headers.clone(),
        Some(body_text),
        enc,
        overflowed,
        false,
        false,
        max_body,
    );
    let location = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone());
    let req_body = build_replay_request_body(&resolved.headers, resolved.body.as_ref(), max_body);
    let store: &TrafficStore = &pool.traffic_store();
    let entry_id = match record_mode {
        RecordMode::Repeater => store
            .record_replay_with_owner(
                &resolved.method,
                &resolved.url,
                req_body,
                resp_body.clone(),
                full_body_bytes,
                status,
                status_text.clone(),
                mime_summary.clone(),
                duration_ms,
                resolved.replayed_from,
                resolved.session_id.clone(),
                None,
                resolved.project_id.clone(),
                resolved.owner.clone(),
            )
            .id,
        RecordMode::PathProbe => {
            let exchange = NewTrafficExchange {
                source: "path_probe".to_string(),
                owner: resolved.owner.clone(),
                session_id: resolved.session_id.clone(),
                project_id: resolved.project_id.clone(),
                method: resolved.method.clone(),
                url: resolved.url.clone(),
                status: Some(status),
                status_text: Some(status_text.clone()),
                mime: mime_summary.clone(),
                resource_type: Some("Other".to_string()),
                state: TrafficState::Complete,
                duration_ms: Some(duration_ms),
                request: Some(req_body),
                response: Some(resp_body.clone()),
                response_body_bytes: Some(full_body_bytes),
                wire_bytes: Some(full_body_bytes),
                replayed_from: resolved.replayed_from,
                ..NewTrafficExchange::default()
            };
            store.record_exchange(exchange).map(|s| s.id).unwrap_or(0)
        }
    };

    Ok(ReplaySuccess {
        entry_id,
        replayed_from: resolved.replayed_from,
        response_json: make_response_json(status, &status_text, &resp_headers, &resp_body, duration_ms),
        status,
        body_bytes: full_body_bytes,
        body_sha256,
        mime: mime_summary,
        location,
        duration_ms,
    })
}

/// Build the in-page `fetch` script. `redirect: "manual"` prevents the browser from silently
/// following redirects past the SSRF policy (an opaque redirect response is reported as a
/// policy error instead; callers that need redirects should use `via: "reqwest"`).
///
/// The response body is truncated to `max_body_bytes` inside the script (marking
/// `body_truncated` and keeping the original `body_bytes` length) so large responses never hit
/// the 10k `evaluate_js` cap or an RPC size limit.
fn browser_fetch_script(
    url: &str,
    method: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&ResolvedBody>,
    max_body_bytes: usize,
) -> String {
    let url_lit = serde_json::to_string(url).unwrap_or_default();
    let method_lit = serde_json::to_string(method).unwrap_or_default();
    let headers_lit = serde_json::to_string(headers).unwrap_or_else(|_| "{}".into());
    let cap = max_body_bytes.max(1);
    let (body_lit, body_is_base64) = match body {
        None => ("null".to_string(), false),
        Some(b) if b.encoding == BodyEncoding::Text && std::str::from_utf8(&b.bytes).is_ok() => {
            let text = std::str::from_utf8(&b.bytes).unwrap_or("");
            (serde_json::to_string(text).unwrap_or_else(|_| "null".into()), false)
        }
        Some(b) => (
            serde_json::to_string(&base64_encode(&b.bytes)).unwrap_or_else(|_| "null".into()),
            true,
        ),
    };
    format!(
        r#"(async () => {{ try {{ const __b = {body_lit}; const __b64 = {body_is_base64}; const __cap = {cap}; const __init = {{ method: {method_lit}, headers: {headers_lit}, credentials: "include", redirect: "manual" }}; if (__b !== null) __init.body = __b64 ? Uint8Array.from(atob(__b), c => c.charCodeAt(0)) : __b; const r = await fetch({url_lit}, __init); if (r.type === "opaqueredirect" || (r.status === 0 && r.type !== "opaque")) {{ return JSON.stringify({{ ok: false, redirect: true, error: "redirect blocked: browser replay cannot validate redirect targets; use via=reqwest" }}); }} const buf = await r.arrayBuffer(); const full = new Uint8Array(buf); const fullLen = full.length; const truncated = fullLen > __cap; const u8 = truncated ? full.subarray(0, __cap) : full; let bin = ""; for (let i = 0; i < u8.length; i += 32768) {{ bin += String.fromCharCode.apply(null, u8.subarray(i, i + 32768)); }} const hs = {{}}; r.headers.forEach((v, k) => {{ hs[k] = hs[k] ? (hs[k] + ", " + v) : v; }}); return JSON.stringify({{ ok: true, status: r.status, status_text: r.statusText || "", headers: hs, body_base64: btoa(bin), body_truncated: truncated, body_bytes: fullLen }}); }} catch (e) {{ return JSON.stringify({{ ok: false, error: String((e && e.message) ? e.message : e) }}); }} }})()"#
    )
}

async fn execute_in_browser(
    pool: &Arc<BrowserPool>,
    resolved: ResolvedReplay,
    scope: Option<&ScopePolicy>,
) -> Result<ReplaySuccess, ReplayError> {
    // Browser replay must use the caller's own session/browser-session instance. Never fall
    // back to `most_recent_instance()` (which would borrow another agent's browser) and verify
    // the selected instance is not owned by a different project.
    let caller_session = resolved.caller_session_id.as_deref();
    let browser_session = resolved.browser_session.as_deref();
    if let Some(caller_project) = resolved.caller_project_id.as_deref() {
        if let Some(inst) = pool.find(caller_session, browser_session)
            && let Some(inst_project) = inst
                .manager
                .project_id()
                .filter(|p| !p.trim().is_empty())
            && inst_project != caller_project
        {
            return Err(ReplayError::forbidden(format!(
                "cross-project browser replay denied: browser instance belongs to project `{inst_project}`"
            )));
        }
    }
    let inst = pool
        .get_or_create_checked_with_project(
            caller_session,
            browser_session,
            resolved.caller_project_id.as_deref(),
        )
        .await
        .map_err(|msg| ReplayError { status: 409, message: msg })?;
    if let Some(caller_project) = resolved.caller_project_id.as_deref()
        && let Some(inst_project) = inst
            .manager
            .project_id()
            .filter(|p| !p.trim().is_empty())
        && inst_project != caller_project
    {
        return Err(ReplayError::forbidden(format!(
            "cross-project browser replay denied: browser instance belongs to project `{inst_project}`"
        )));
    }
    inst.manager.touch_last_used();
    // Forward the project/session scope to the sidecar so browser-side URL changes (HSTS /
    // HTTPS-First upgrades, subresources) stay gated at the CDP Fetch layer as well.
    inst.manager
        .set_scope(scope.filter(|policy| policy.is_enforced()).cloned());

    let max_body_bytes = pool.traffic_store().config().max_body_bytes.max(1);
    let script = browser_fetch_script(
        &resolved.url,
        &resolved.method,
        &resolved.headers,
        resolved.body.as_ref(),
        max_body_bytes,
    );

    // Run the fetch in an isolated owner tab (`<caller>:replay`) instead of the global focus
    // page, so parallel agents' tabs and network activity are never touched.
    let browser_owner = format!(
        "{}:replay",
        resolved
            .caller_owner
            .as_deref()
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .unwrap_or("main")
    );

    let start = Instant::now();
    // Dedicated evaluate_js_raw action: no 10k truncation, bounded by max_chars, and the
    // timeout_ms budget is passed through to _runtime_evaluate; the Rust timeout adds margin.
    let res = inst
        .manager
        .request(
            "act",
            json!({
                "action": "evaluate_js_raw",
                "owner": browser_owner,
                "script": script,
                "max_chars": max_body_bytes.saturating_mul(2).saturating_add(65_536),
                "timeout_ms": resolved.timeout_ms,
            }),
            Some(Duration::from_millis(resolved.timeout_ms.saturating_add(15_000))),
        )
        .await
        .map_err(|e| ReplayError::bad_gateway(format!("browser in-page fetch failed: {e}")))?;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    let raw_msg = res
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| res.get("message").filter(|v| v.is_object()).map(|v| v.to_string()))
        .unwrap_or_default();
    let parsed_outer: Value = serde_json::from_str(&raw_msg).map_err(|e| {
        ReplayError::bad_gateway(format!("could not parse browser fetch result JSON: {e}"))
    })?;
    let obj: Value = match parsed_outer.as_str() {
        Some(inner_str) => serde_json::from_str(inner_str).map_err(|e| {
            ReplayError::bad_gateway(format!("could not parse browser fetch result payload: {e}"))
        })?,
        None => parsed_outer,
    };

    if obj.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = obj
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("in-page fetch rejected");
        if obj.get("redirect").and_then(Value::as_bool) == Some(true) {
            return Err(ReplayError::forbidden(format!("blocked by policy: {msg}")));
        }
        return Err(ReplayError::bad_gateway(format!("in-page fetch failed: {msg}")));
    }

    let status_u64 = obj.get("status").and_then(Value::as_u64).ok_or_else(|| {
        ReplayError::bad_gateway("browser fetch result JSON missing numeric `status`")
    })?;
    let status = u16::try_from(status_u64)
        .map_err(|_| ReplayError::bad_gateway("browser fetch result `status` out of range"))?;
    let status_text = obj
        .get("status_text")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| reqwest::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).map(str::to_string))
        .unwrap_or_default();

    let mut resp_headers = BTreeMap::new();
    if let Some(h) = obj.get("headers").and_then(Value::as_object) {
        for (k, v) in h {
            if let Some(s) = v.as_str() {
                resp_headers.insert(k.clone(), s.to_string());
            }
        }
    }
    let content_type = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let mime_summary = content_type
        .as_deref()
        .map(|ct| ct.split(';').next().unwrap_or(ct).trim().to_string());

    let b64 = obj.get("body_base64").and_then(Value::as_str).unwrap_or("");
    let bytes = base64_decode(b64)
        .map_err(|e| ReplayError::bad_gateway(format!("invalid base64 body from browser fetch: {e}")))?;
    let body_truncated = obj
        .get("body_truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let full_body_bytes = obj
        .get("body_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(bytes.len() as u64);
    let body_sha256 = sha256_hex(&bytes);
    let (body_text, enc) = bytes_to_text_or_base64(&bytes, content_type.as_deref());
    let max_body = pool.traffic_store().config().max_body_bytes;
    let resp_body = build_body_for_limit(
        resp_headers.clone(),
        Some(body_text),
        enc,
        body_truncated,
        false,
        false,
        max_body,
    );
    let location = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone());
    let req_body = build_replay_request_body(&resolved.headers, resolved.body.as_ref(), max_body);

    let store: &TrafficStore = &pool.traffic_store();
    let summary = store.record_replay_with_owner(
        &resolved.method,
        &resolved.url,
        req_body,
        resp_body.clone(),
        full_body_bytes,
        status,
        status_text.clone(),
        mime_summary.clone(),
        duration_ms,
        resolved.replayed_from,
        resolved
            .caller_session_id
            .clone()
            .or(resolved.session_id.clone())
            .or_else(|| inst.session_id.clone()),
        Some(inst.key.clone()),
        resolved.project_id.clone(),
        resolved.owner.clone(),
    );

    Ok(ReplaySuccess {
        entry_id: summary.id,
        replayed_from: resolved.replayed_from,
        response_json: make_response_json(status, &status_text, &resp_headers, &resp_body, duration_ms),
        status,
        body_bytes: full_body_bytes,
        body_sha256,
        mime: mime_summary,
        location,
        duration_ms,
    })
}

// ---------------------------------------------------------------------------
// Batch path probing (`traffic_replay.batch`)
// ---------------------------------------------------------------------------

pub const DEFAULT_BATCH_CONCURRENCY: usize = 4;
pub const DEFAULT_BATCH_RATE_PER_SEC: f64 = 5.0;
pub const DEFAULT_BATCH_TIMEOUT_MS: u64 = 8_000;
pub const DEFAULT_BATCH_MAX_PATHS: usize = 60;
/// Hard cap on paths probed in one batch.
pub const MAX_BATCH_PATHS: usize = 100;
/// Maximum bypass-character variants allowed in red-team mode when `allow_bypass: true`.
pub const MAX_BATCH_BYPASS_VARIANTS: usize = 5;

/// Parsed and validated configuration for one `traffic_replay.batch` run.
#[derive(Debug, Clone)]
pub struct BatchProbeSpec {
    pub base_url: String,
    /// Raw inline + wordlist path candidates (validated/deduped inside [`execute_batch_probes`]).
    pub paths: Vec<String>,
    pub method: String,
    pub concurrency: usize,
    pub rate_per_sec: f64,
    pub timeout_ms: u64,
    pub max_paths: usize,
    pub allow_bypass: bool,
    /// True when the calling agent runs in SRC engagement mode.
    pub src_mode: bool,
}

/// Soft-404 baseline metadata returned to callers.
#[derive(Debug, Clone)]
pub struct BatchBaseline {
    pub status: Option<u16>,
    pub size: u64,
    pub error: Option<String>,
}

/// One probed path result row.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BatchProbeItem {
    pub path: String,
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub size: u64,
    pub mime: Option<String>,
    pub traffic_id: u64,
    pub location: Option<String>,
    pub duration_ms: f64,
    pub likely_soft_404: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate result of a batch probe run.
#[derive(Debug, Clone, Default)]
pub struct BatchProbeOutcome {
    pub rejected_paths: Vec<String>,
    pub blocked_bypass: Vec<String>,
    pub baseline: Option<BatchBaseline>,
    pub results: Vec<BatchProbeItem>,
    pub cancelled: bool,
}

fn bypass_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(%u200b|%e2%80%8b|%e2%80%8c|%ef%bb%bf|;\.|%3b\.|\.\.%2f|\.\.;/)")
            .expect("bypass signature regex must compile")
    })
}

/// Whether a probe path contains a known WAF/auth bypass signature.
pub fn path_has_bypass_signature(path: &str) -> bool {
    bypass_regex().is_match(path)
}

/// Validate one probe path candidate: must start with a single `/`, must not be a full URL,
/// must not contain backslashes or control characters. Returns the trimmed path.
pub fn validate_probe_path(raw: &str) -> Result<String, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("path contains control characters".to_string());
    }
    let p = raw.trim();
    if p.is_empty() {
        return Err("empty path".to_string());
    }
    if !p.starts_with('/') || p.starts_with("//") {
        return Err("path must start with a single `/`".to_string());
    }
    if p.contains("://") {
        return Err("full URLs are not allowed in probe paths".to_string());
    }
    if p.contains('\\') {
        return Err("backslash is not allowed in probe paths".to_string());
    }
    Ok(p.to_string())
}

/// Join a validated path onto the base URL (preserving the base path prefix, e.g.
/// `https://host/prod-api` + `/user` -> `https://host/prod-api/user`) and verify the resulting
/// target stays on the same origin as the base URL.
pub fn join_probe_url(base_url_trimmed: &str, path: &str) -> Result<String, String> {
    let base = reqwest::Url::parse(base_url_trimmed)
        .map_err(|e| format!("invalid base_url: {e}"))?;
    let joined = format!("{}{}", base_url_trimmed.trim_end_matches('/'), path);
    let target =
        reqwest::Url::parse(&joined).map_err(|e| format!("invalid probe URL: {e}"))?;
    if origin_key(&target) != origin_key(&base) {
        return Err("path escapes target origin".to_string());
    }
    Ok(target.to_string())
}

#[derive(Debug, Clone, Default)]
struct Soft404Baseline {
    status: Option<u16>,
    size: u64,
    sha256: Option<String>,
}

impl Soft404Baseline {
    fn is_likely_soft_404(&self, status: u16, size: u64, sha256: &str) -> bool {
        let Some(base_status) = self.status else {
            return false;
        };
        if base_status != 404 && base_status != 200 {
            return false;
        }
        if status != base_status {
            return false;
        }
        size.abs_diff(self.size) <= 32 || self.sha256.as_deref() == Some(sha256)
    }
}

fn is_cancelled(flag: &Option<Arc<AtomicBool>>) -> bool {
    flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed))
}

async fn cancel_wait(flag: Option<Arc<AtomicBool>>) {
    match flag {
        Some(f) => loop {
            if f.load(Ordering::Relaxed) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        },
        None => std::future::pending::<()>().await,
    }
}

async fn run_cancellable<F, T>(fut: F, flag: &Option<Arc<AtomicBool>>) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    if is_cancelled(flag) {
        return None;
    }
    tokio::select! {
        out = fut => Some(out),
        _ = cancel_wait(flag.clone()) => None,
    }
}

fn round_ms(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn probe_input(url: String, method: String, timeout_ms: u64, caller: &ReplayCaller) -> ReplayInput {
    ReplayInput {
        url: Some(url),
        method: Some(method),
        follow_redirects: false,
        timeout_ms,
        via: "reqwest".to_string(),
        session_id: caller.session_id.clone(),
        project_id: caller.project_id.clone(),
        owner: caller.owner.clone(),
        ..ReplayInput::default()
    }
}

/// Run rate-limited, scope-checked batch probing per the `traffic_replay.batch` contract.
///
/// The caller is expected to have verified that `scope.is_enforced()` and that the engagement
/// mode allows the chosen method; this function re-validates paths, scope, SRC method and
/// bypass-path rules defensively, sends one soft-404 baseline request, then probes each path
/// through [`execute_replay_impl`] (reusing SSRF policy, DNS pinning, timeouts and per-request
/// error isolation).
pub async fn execute_batch_probes(
    pool: &Arc<BrowserPool>,
    spec: &BatchProbeSpec,
    caller: &ReplayCaller,
    scope: &ScopePolicy,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<BatchProbeOutcome, ReplayError> {
    if !scope.is_enforced() {
        return Err(ReplayError::forbidden(
            "batch probing requires project scope to be configured first (set project scope domains/cidrs)",
        ));
    }
    let base_raw = spec.base_url.trim();
    let base_url = reqwest::Url::parse(base_raw)
        .map_err(|e| ReplayError::bad_request(format!("invalid `base_url`: {e}")))?;
    if !matches!(base_url.scheme(), "http" | "https") {
        return Err(ReplayError::bad_request(format!(
            "invalid `base_url` scheme `{}` (only http/https allowed)",
            base_url.scheme()
        )));
    }
    if base_url.query().is_some() || base_url.fragment().is_some() {
        return Err(ReplayError::bad_request(
            "`base_url` must not contain a query string or fragment",
        ));
    }
    scope
        .check_url(base_raw)
        .map_err(|e| ReplayError::forbidden(e.to_string()))?;

    let raw_method = spec.method.trim();
    let method = if raw_method.is_empty() {
        "GET".to_string()
    } else {
        raw_method.to_ascii_uppercase()
    };
    reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| {
        ReplayError::bad_request(format!("invalid HTTP `method` `{method}`"))
    })?;
    if spec.src_mode && !is_safe_probe_method(&method) {
        return Err(ReplayError::forbidden(format!(
            "method `{method}` is not allowed in SRC mode (only GET, HEAD, OPTIONS)"
        )));
    }

    let base_trimmed = base_raw.trim_end_matches('/');
    let mut rejected_paths: Vec<String> = Vec::new();
    let mut valid_paths: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in &spec.paths {
        match validate_probe_path(raw) {
            Ok(path) => match join_probe_url(base_trimmed, &path) {
                Ok(target) if scope.check_url(&target).is_ok() => {
                    if seen.insert(path.clone()) {
                        valid_paths.push(path);
                    }
                }
                _ => rejected_paths.push(raw.trim().to_string()),
            },
            Err(_) => rejected_paths.push(raw.trim().to_string()),
        }
    }

    let bypass_matches: Vec<String> = valid_paths
        .iter()
        .filter(|p| path_has_bypass_signature(p))
        .cloned()
        .collect();
    let (mut allowed, blocked_bypass) = if bypass_matches.is_empty() {
        (valid_paths, Vec::new())
    } else if spec.src_mode {
        let allowed = valid_paths
            .into_iter()
            .filter(|p| !path_has_bypass_signature(p))
            .collect();
        (allowed, bypass_matches)
    } else if !spec.allow_bypass {
        return Err(ReplayError::forbidden(format!(
            "bypass-character paths require `allow_bypass: true` in red-team mode (blocked {} path(s): {})",
            bypass_matches.len(),
            bypass_matches.join(", ")
        )));
    } else if bypass_matches.len() > MAX_BATCH_BYPASS_VARIANTS {
        return Err(ReplayError::forbidden(format!(
            "too many bypass variant paths ({} > {}); split into smaller batches",
            bypass_matches.len(),
            MAX_BATCH_BYPASS_VARIANTS
        )));
    } else {
        (valid_paths, Vec::new())
    };

    let limit = spec.max_paths.clamp(1, MAX_BATCH_PATHS);
    allowed.truncate(limit);

    if allowed.is_empty() {
        return Ok(BatchProbeOutcome {
            rejected_paths,
            blocked_bypass,
            baseline: None,
            results: Vec::new(),
            cancelled: false,
        });
    }

    // Soft-404 baseline request: GET `<base>/__oxsy_nf_<8 hex>` through the same scoped replay
    // path. It is not sent if there are no valid probe paths (see early return above).
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let baseline_path = format!("/__oxsy_nf_{}", &nonce[..8.min(nonce.len())]);
    let baseline_url = join_probe_url(base_trimmed, &baseline_path)
        .map_err(|e| ReplayError::bad_request(format!("invalid baseline path: {e}")))?;
    scope
        .check_url(&baseline_url)
        .map_err(|e| ReplayError::forbidden(e.to_string()))?;
    let baseline_input = probe_input(baseline_url, "GET".to_string(), spec.timeout_ms, caller);
    let baseline_fut = execute_replay_impl(
        pool,
        &baseline_input,
        caller,
        Some(scope),
        RecordMode::PathProbe,
    );
    let baseline_out = run_cancellable(baseline_fut, &cancel_flag).await;
    let (baseline_info, soft404) = match baseline_out {
        None => {
            return Ok(BatchProbeOutcome {
                rejected_paths,
                blocked_bypass,
                baseline: None,
                results: Vec::new(),
                cancelled: true,
            });
        }
        Some(Ok(res)) => (
            Some(BatchBaseline {
                status: Some(res.status),
                size: res.body_bytes,
                error: None,
            }),
            Soft404Baseline {
                status: Some(res.status),
                size: res.body_bytes,
                sha256: Some(res.body_sha256),
            },
        ),
        Some(Err(e)) if e.status == 403 || e.status == 400 => return Err(e),
        Some(Err(e)) => (
            Some(BatchBaseline {
                status: None,
                size: 0,
                error: Some(format!("{}: {}", e.status, e.message)),
            }),
            Soft404Baseline::default(),
        ),
    };

    let rate_per_sec = if spec.rate_per_sec.is_finite() && spec.rate_per_sec > 0.0 {
        spec.rate_per_sec
    } else {
        DEFAULT_BATCH_RATE_PER_SEC
    };
    let interval = Duration::from_secs_f64(1.0 / rate_per_sec);
    let limiter = Arc::new(Mutex::new(Instant::now()));
    let semaphore = Arc::new(Semaphore::new(spec.concurrency.clamp(1, 8)));
    let mut join_set: JoinSet<(usize, Option<BatchProbeItem>)> = JoinSet::new();
    let mut slots: Vec<Option<BatchProbeItem>> = (0..allowed.len()).map(|_| None).collect();
    let mut cancelled = false;

    for (idx, path) in allowed.into_iter().enumerate() {
        if is_cancelled(&cancel_flag) {
            cancelled = true;
            break;
        }
        let target_url = match join_probe_url(base_trimmed, &path) {
            Ok(u) => u,
            Err(_) => {
                rejected_paths.push(path);
                continue;
            }
        };
        if scope.check_url(&target_url).is_err() {
            rejected_paths.push(path);
            continue;
        }
        let pool_c = Arc::clone(pool);
        let caller_c = caller.clone();
        let scope_c = scope.clone();
        let flag_c = cancel_flag.clone();
        let method_c = method.clone();
        let basel_c = soft404.clone();
        let limiter_c = Arc::clone(&limiter);
        let sem_c = Arc::clone(&semaphore);
        let timeout_ms = spec.timeout_ms;
        join_set.spawn(async move {
            if is_cancelled(&flag_c) {
                return (idx, None);
            }
            let permit = tokio::select! {
                p = sem_c.acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => return (idx, None),
                },
                _ = cancel_wait(flag_c.clone()) => return (idx, None),
            };
            let scheduled = {
                let mut next = limiter_c.lock().await;
                let now = Instant::now();
                let at = if *next > now { *next } else { now };
                *next = at + interval;
                at
            };
            let now = Instant::now();
            if scheduled > now {
                let wait = scheduled.duration_since(now);
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = cancel_wait(flag_c.clone()) => return (idx, None),
                }
            }
            if is_cancelled(&flag_c) {
                return (idx, None);
            }
            let input = probe_input(target_url.clone(), method_c.clone(), timeout_ms, &caller_c);
            let started = Instant::now();
            let outcome = tokio::select! {
                r = execute_replay_impl(&pool_c, &input, &caller_c, Some(&scope_c), RecordMode::PathProbe) => Some(r),
                _ = cancel_wait(flag_c.clone()) => None,
            };
            drop(permit);
            let item = match outcome {
                None => return (idx, None),
                Some(Ok(res)) => {
                    let likely_soft_404 =
                        basel_c.is_likely_soft_404(res.status, res.body_bytes, &res.body_sha256);
                    BatchProbeItem {
                        path: path.clone(),
                        url: target_url,
                        method: method_c,
                        status: Some(res.status),
                        size: res.body_bytes,
                        mime: res.mime,
                        traffic_id: res.entry_id,
                        location: res.location,
                        duration_ms: round_ms(res.duration_ms),
                        likely_soft_404,
                        error: None,
                    }
                }
                Some(Err(e)) => {
                    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                    BatchProbeItem {
                        path: path.clone(),
                        url: target_url,
                        method: method_c,
                        status: None,
                        size: 0,
                        mime: None,
                        traffic_id: 0,
                        location: None,
                        duration_ms: round_ms(elapsed_ms),
                        likely_soft_404: false,
                        error: Some(format!("{}: {}", e.status, e.message)),
                    }
                }
            };
            (idx, Some(item))
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, Some(item))) => {
                if let Some(slot) = slots.get_mut(idx) {
                    *slot = Some(item);
                }
            }
            Ok((_, None)) => cancelled = true,
            Err(_) => cancelled = true,
        }
    }
    if is_cancelled(&cancel_flag) {
        cancelled = true;
    }

    let results: Vec<BatchProbeItem> = slots.into_iter().flatten().collect();
    Ok(BatchProbeOutcome {
        rejected_paths,
        blocked_bypass,
        baseline: baseline_info,
        results,
        cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_replay_input_body_encoding_aliases_and_owner() {
        // Default text encoding.
        let text = parse_replay_input(&json!({"url": "http://example.com/", "body": "hi"})).unwrap();
        assert_eq!(text.body_encoding, BodyEncoding::Text);
        assert_eq!(text.owner, None);

        // Explicit body_encoding base64.
        let b64 = parse_replay_input(&json!({
            "url": "http://example.com/", "body": "AAEC", "body_encoding": "BASE64"
        }))
        .unwrap();
        assert_eq!(b64.body_encoding, BodyEncoding::Base64);

        // is_base64 boolean alias.
        let alias = parse_replay_input(&json!({
            "url": "http://example.com/", "body": "AAEC", "is_base64": true
        }))
        .unwrap();
        assert_eq!(alias.body_encoding, BodyEncoding::Base64);
        let alias_false = parse_replay_input(&json!({
            "url": "http://example.com/", "body": "AAEC", "is_base64": false
        }))
        .unwrap();
        assert_eq!(alias_false.body_encoding, BodyEncoding::Text);

        // Agreeing aliases are accepted; conflicting / invalid values are 400.
        assert!(parse_replay_input(&json!({
            "url": "http://example.com/", "body": "AAEC", "body_encoding": "base64", "is_base64": true
        }))
        .is_ok());
        for bad in [
            json!({"url": "http://example.com/", "body": "AAEC", "body_encoding": "base64", "is_base64": false}),
            json!({"url": "http://example.com/", "body": "AAEC", "body_encoding": "hex"}),
            json!({"url": "http://example.com/", "body": "AAEC", "body_encoding": 1}),
            json!({"url": "http://example.com/", "body": "AAEC", "is_base64": "yes"}),
            json!({"url": "http://example.com/", "owner": 5}),
        ] {
            let err = parse_replay_input(&bad).unwrap_err();
            assert_eq!(err.status, 400, "{bad}: {err}");
        }

        let owned = parse_replay_input(&json!({
            "url": "http://example.com/", "owner": " sub-7 ", "follow_redirects": true
        }))
        .unwrap();
        assert_eq!(owned.owner.as_deref(), Some("sub-7"));
        assert!(owned.follow_redirects);
    }

    #[tokio::test]
    async fn redirect_targets_are_revalidated_against_policy() {
        let policy = BrowserPolicyConfig { block_private: true, ..Default::default() };
        let current = reqwest::Url::parse("http://8.8.8.8/a/b").unwrap();
        // Relative redirect joins and passes the policy for a public IP.
        let next = validate_redirect_target(&current, "../c?x=1", &policy).await.unwrap();
        assert_eq!(next.as_str(), "http://8.8.8.8/c?x=1");

        // Private/loopback, metadata (even with block_private=false) and non-http schemes are blocked.
        for target in [
            "http://127.0.0.1/admin",
            "http://10.0.0.5/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "ftp://example.com/a",
        ] {
            let err = validate_redirect_target(&current, target, &policy).await.unwrap_err();
            assert_eq!(err.status, 403, "{target}: {err}");
            assert!(err.message.contains("policy"), "{target}: {err}");
        }
        let open = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let err = validate_redirect_target(&current, "http://169.254.169.254/", &open).await.unwrap_err();
        assert_eq!(err.status, 403, "metadata always blocked: {err}");

        // Allowlist applies to redirect hops too.
        let allow = BrowserPolicyConfig {
            allow_domains: vec!["8.8.8.8".into()],
            block_private: true,
            ..Default::default()
        };
        assert!(validate_redirect_target(&current, "http://8.8.8.8/ok", &allow).await.is_ok());
        let err = validate_redirect_target(&current, "http://1.1.1.1/other", &allow).await.unwrap_err();
        assert_eq!(err.status, 403, "{err}");
    }

    #[test]
    fn browser_fetch_script_uses_manual_redirect_and_reports_opaque_redirect() {
        let script = browser_fetch_script(
            "http://example.com/api",
            "POST",
            &BTreeMap::from([("X-Test".to_string(), "1".to_string())]),
            None,
            4096,
        );
        assert!(script.contains("redirect: \"manual\""), "{script}");
        assert!(script.contains("opaqueredirect"), "{script}");
        assert!(script.contains("credentials: \"include\""), "{script}");
        assert!(script.contains("fetch(\"http://example.com/api\""), "{script}");
        assert!(script.contains("const __cap = 4096"), "{script}");
        assert!(script.contains("body_truncated"), "{script}");
        assert!(script.contains("body_bytes"), "{script}");
    }

    #[tokio::test]
    async fn browser_replay_large_response_is_not_truncated_to_10k_or_502() {
        use crate::browser::fake::FakeSidecar;
        use crate::traffic::TrafficConfig;
        let fake = FakeSidecar::new("replay-large-browser");
        let mut cfg = fake.config();
        cfg.policy.block_private = false;
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let root = std::env::temp_dir().join(format!("oxsy-replay-large-{}", uuid::Uuid::new_v4()));
        let pool = Arc::new(BrowserPool::new(
            cfg,
            traffic,
            root.join("profiles"),
            root.join("shots"),
        ));
        let input = parse_replay_input(&json!({
            "url": "http://large-fetch.test/big",
            "via": "browser",
            "timeout_ms": 5000
        }))
        .unwrap();
        let res = execute_replay(&pool, &input, &ReplayCaller::default())
            .await
            .expect("large browser replay must not 502");
        let body = res.response_json["body"].as_str().unwrap_or("");
        assert!(body.len() > 20_000, "body truncated: {} chars", body.len());
        assert!(body.contains("XXXX"));
        assert_eq!(res.response_json["body_truncated"], false);
        assert_eq!(res.response_json["status"], 200);
        if let Some(inst) = pool.most_recent_instance() {
            inst.manager.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cross_project_replay_by_id_is_rejected() {
        use crate::traffic::TrafficConfig;
        let store = crate::traffic::TrafficStore::new(TrafficConfig::default());
        store.handle_notification_for_project(
            &json!({
                "key": "k1", "phase": "request",
                "request": {"method": "GET", "url": "http://127.0.0.1:1/private-a", "headers": {}, "timestamp_ms": 1}
            }),
            Some("s1"), Some("s1"), Some("proj-a"),
        );
        store.handle_notification_for_project(
            &json!({
                "key": "k1", "phase": "response",
                "response": {"status": 200, "status_text": "OK", "headers": {}, "body": "ok", "body_encoding": "text", "body_bytes": 2, "resource_type": "Document", "timing": {"ttfb_ms": 1.0, "duration_ms": 2.0, "started_at_ms": 1}}
            }),
            Some("s1"), Some("s1"), Some("proj-a"),
        );
        let rows = store.query(&crate::traffic::TrafficFilter::default());
        assert_eq!(rows.len(), 1, "{rows:?}");
        let id = rows[0].id;

        // Another project's caller is denied before any request is sent, even if the model
        // supplies `project_id: "proj-a"` in its input (input must not override caller scope).
        let spoofed = parse_replay_input(&json!({
            "id": id, "project_id": "proj-a", "url": "http://127.0.0.1:1/private-a"
        }))
        .unwrap();
        let other_caller = ReplayCaller {
            project_id: Some("proj-b".into()),
            session_id: Some("s2".into()),
            owner: Some("sub-b".into()),
        };
        let err = match resolve_input(&spoofed, &store, &other_caller) {
            Err(err) => err,
            Ok(_) => panic!("expected cross-project replay rejection"),
        };
        assert_eq!(err.status, 403, "{err}");
        assert!(err.message.contains("cross-project"), "{err}");

        // Same project is allowed.
        let ok_input = parse_replay_input(&json!({
            "id": id, "url": "http://127.0.0.1:1/private-a"
        }))
        .unwrap();
        let same_caller = ReplayCaller {
            project_id: Some("proj-a".into()),
            session_id: Some("s1".into()),
            owner: Some("sub-a".into()),
        };
        let resolved = resolve_input(&ok_input, &store, &same_caller).unwrap();
        assert_eq!(resolved.url, "http://127.0.0.1:1/private-a");
        assert_eq!(resolved.caller_project_id.as_deref(), Some("proj-a"));

        // A project-scoped caller may not replay an unattributed entry either.
        store.handle_notification(&json!({
            "key": "loose", "phase": "request",
            "request": {"method": "GET", "url": "http://127.0.0.1:1/loose", "headers": {}, "timestamp_ms": 2}
        }));
        let loose_id = store
            .query(&crate::traffic::TrafficFilter::default())
            .into_iter()
            .find(|s| s.key == "loose")
            .unwrap()
            .id;
        assert!(store.get(loose_id).unwrap().summary.project_id.is_none());
        let loose_input = parse_replay_input(&json!({"id": loose_id})).unwrap();
        let err = resolve_input(&loose_input, &store, &same_caller).unwrap_err();
        assert_eq!(err.status, 403, "{err}");
        assert!(err.message.contains("unattributed"), "{err}");
        // Unscoped callers (no caller project) retain access for CLI/tests.
        assert!(resolve_input(&loose_input, &store, &ReplayCaller::default()).is_ok());
    }

    #[tokio::test]
    async fn browser_replay_uses_caller_isolated_instance_and_never_borrows_another_projects() {
        use crate::browser::fake::FakeSidecar;
        use crate::traffic::TrafficConfig;
        let fake = FakeSidecar::new("replay-browser-owner");
        let mut cfg = fake.config();
        cfg.policy.block_private = false;
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let root = std::env::temp_dir().join(format!("oxsy-replay-owner-{}", uuid::Uuid::new_v4()));
        let pool = Arc::new(BrowserPool::new(
            cfg,
            traffic,
            root.join("profiles"),
            root.join("shots"),
        ));
        // Another project/session has a live browser instance (the most recent one).
        let other = pool.get_or_create_with_project(Some("sess-b"), None, Some("proj-b"));
        assert_eq!(other.manager.project_id().as_deref(), Some("proj-b"));

        // A project-A caller with a different session gets its own instance, never sess-b.
        let input = parse_replay_input(&json!({
            "url": "http://fetch-target.test/owned",
            "via": "browser",
            "timeout_ms": 5000
        }))
        .unwrap();
        let caller_a = ReplayCaller {
            project_id: Some("proj-a".into()),
            session_id: Some("sess-a".into()),
            owner: Some("sub-a".into()),
        };
        let res = execute_replay(&pool, &input, &caller_a).await.expect("browser replay");
        assert_eq!(res.response_json["status"], 200);
        let inst_a = pool.find(Some("sess-a"), None).expect("caller instance created");
        assert_eq!(inst_a.manager.project_id().as_deref(), Some("proj-a"));
        assert_eq!(
            other.manager.project_id().as_deref(),
            Some("proj-b"),
            "other project's instance must not be re-parented or reused"
        );
        assert_ne!(inst_a.key, other.key);

        // A project-A caller that tries to select project B's session is rejected before RPC.
        let hijack = ReplayCaller {
            project_id: Some("proj-a".into()),
            session_id: Some("sess-b".into()),
            owner: Some("sub-a".into()),
        };
        let err = execute_replay(&pool, &input, &hijack).await.unwrap_err();
        assert_eq!(err.status, 403, "{err}");
        assert!(err.message.contains("cross-project browser replay denied"), "{err}");
        assert_eq!(other.manager.project_id().as_deref(), Some("proj-b"));

        // An unscoped caller with no session uses the default instance, still never borrowing
        // the most-recent instance owned by project B.
        let unscoped = ReplayCaller::default();
        let res = execute_replay(&pool, &input, &unscoped).await.expect("default instance replay");
        assert_eq!(res.response_json["status"], 200);
        let default_inst = pool.find(None, None).expect("default instance");
        assert_eq!(default_inst.manager.project_id(), None, "unscoped replay does not adopt orig project");
        assert_eq!(other.manager.project_id().as_deref(), Some("proj-b"));

        for inst in pool.all_instances() {
            inst.manager.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
