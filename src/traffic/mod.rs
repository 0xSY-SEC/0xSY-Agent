//! In-memory + JSONL-persisted HTTP/WebSocket traffic store for the traffic panel (P3 / E5).
//!
//! * Sidecar `traffic` notifications (`request` / `response` / `failed` phases keyed by `key`)
//!   merge into one entry per request. Sidecar `traffic_ws` notifications (`socket_key` keyed)
//!   merge into one WebSocket connection entry per `socket_key` (`key` = `ws:<socket_key>`).
//! * Replays (`record_replay`) and WebSocket updates create/update entries in the same store
//!   and publish live SSE events (`new` / `update` / `clear`) on a bounded `broadcast` channel.
//!   Bulk project mutations publish a reset sequence (`clear` followed by `update` for every
//!   remaining entry) so clients drop removed entries and keep the rest without a new action type.
//! * Entries carry `session_id`, `instance_key` (pool instance tags) and `source`
//!   (`"browser"` or `"repeater"`); `TrafficDetail` also carries `frames` and `replayed_from`.
//! * Optional JSONL snapshot append (`persist_path`): each mutation appends the full
//!   `TrafficDetail` JSON on one line; on open, lines are deduplicated by `key` (last wins),
//!   sorted by `id`, last `max_entries` restored with `next_id = max_id + 1`, and the file is
//!   compacted. A `{"__meta":{"next_id":N}}` metadata line records the next id so `clear()` /
//!   project purge never reuse ids after a restart. `clear()` empties both memory and the JSONL
//!   file (leaving only the metadata line). Ids at or above
//!   [`MANUAL_TRAFFIC_ID_BASE`] are reserved for synthetic vulnerability traffic ids and are
//!   never allocated by the store.

pub mod export;
pub mod proxy;
pub mod replay;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex as StdMutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

/// Broadcast channel capacity for live traffic events.
pub const TRAFFIC_EVENT_CHANNEL_CAP: usize = 256;
/// Maximum WebSocket frames retained per connection entry (`size` keeps cumulative bytes).
pub const MAX_WS_FRAMES_PER_ENTRY: usize = 500;
/// Maximum retained size of one WebSocket frame payload in bytes (256 KiB). Longer frames are
/// truncated and marked `truncated`.
pub const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
/// Maximum cumulative retained WebSocket frame bytes per connection entry (8 MiB). When
/// exceeded, oldest frames are dropped and `frames_truncated` is set.
pub const MAX_WS_CONNECTION_BYTES: usize = 8 * 1024 * 1024;
/// Maximum serialized size of one persisted JSONL traffic snapshot line (16 MiB). Oversized
/// entries drop their WS frames / bodies before persistence (or are skipped if still too big).
pub const MAX_PERSIST_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Synthetic `traffic_id` range reserved for vulnerability records created from `traffic_annotate`
/// URL mode (`crate::vulns::manual_traffic_id`). `TrafficStore` never allocates ids at or above
/// this base so the two id spaces cannot collide.
pub const MANUAL_TRAFFIC_ID_BASE: u64 = crate::vulns::MANUAL_TRAFFIC_ID_BASE;
/// JSONL metadata line key (`{"__meta":{"next_id":N}}`) persisted alongside entry lines.
const JSONL_META_KEY: &str = "__meta";
/// Upper bound on the per-store broadcast channel capacity when sized for bulk reset bursts.
const MAX_EVENT_CHANNEL_CAP: usize = 8_192;
/// Source label for traffic initiated by the agent itself (web_fetch, bash/skill proxy).
pub const AGENT_TRAFFIC_SOURCE: &str = "agent";
/// Owner suffix for traffic captured from the agent's `web_fetch` tool.
pub const WEB_FETCH_OWNER_SUFFIX: &str = "web-fetch";
/// Owner suffix for traffic captured by the per-command shell capture proxy.
pub const BASH_PROXY_OWNER_SUFFIX: &str = "bash-proxy";
/// Maximum bytes captured for one header value (both fetch and shell proxy paths).
pub const MAX_CAPTURED_HEADER_VALUE_BYTES: usize = 8 * 1024;
/// Maximum number of headers captured on one request/response.
pub const MAX_CAPTURED_HEADERS: usize = 128;
/// Replacement value stored for credential-bearing headers (`Authorization`, `Cookie`, ...).
pub const REDACTED_HEADER_VALUE: &str = "[REDACTED]";
/// Replacement inserted for configured secret values found in captured bodies / WS frames.
pub const SECRET_REDACTED_VALUE: &str = "***";
/// Replacement inserted for sensitive URL components (userinfo, secret query values).
pub const URL_REDACTED_VALUE: &str = "***";
/// Rewrite the JSONL snapshot after this many appended snapshot lines to keep the file bounded
/// (the append log contains superseded full snapshots for every phase/update).
pub const PERSIST_REWRITE_AFTER_APPENDS: u32 = 256;
/// Rewrite the JSONL snapshot once the append log exceeds this many bytes.
pub const PERSIST_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Values explicitly provided as `sensitive_data` / `OXSY_SECRET_*` and registered for
/// in-store redaction. Values shorter than 3 characters are included when explicitly supplied.
static REDACTION_SECRETS: OnceLock<RwLock<BTreeSet<String>>> = OnceLock::new();

fn redaction_secret_set() -> &'static RwLock<BTreeSet<String>> {
    REDACTION_SECRETS.get_or_init(|| RwLock::new(BTreeSet::new()))
}

/// Register secret values that must never be persisted or returned verbatim. Empty values are
/// ignored; short values (< 3 chars) are kept because they were explicitly configured.
pub fn register_redaction_secrets<I>(secrets: I)
where
    I: IntoIterator<Item = String>,
{
    let mut set = redaction_secret_set().write().unwrap_or_else(|p| p.into_inner());
    for secret in secrets {
        if !secret.is_empty() {
            set.insert(secret);
        }
    }
}

/// All active secret values (registered + `OXSY_SECRET_*` env), longest first so a longer secret
/// is replaced before a shorter prefix.
pub fn redaction_secrets() -> Vec<String> {
    let mut values: BTreeSet<String> = redaction_secret_set()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    for (key, value) in std::env::vars() {
        if key.starts_with("OXSY_SECRET_") && !key["OXSY_SECRET_".len()..].is_empty() && !value.is_empty() {
            values.insert(value);
        }
    }
    let mut out: Vec<String> = values.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}

/// Merge extra secret values (e.g. a pool's `sensitive_data`) into the active redaction list.
pub fn merge_redaction_secrets(extra: &[String]) -> Vec<String> {
    let mut values: BTreeSet<String> = redaction_secrets().into_iter().collect();
    for secret in extra {
        if !secret.is_empty() {
            values.insert(secret.clone());
        }
    }
    let mut out: Vec<String> = values.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}

/// Truncate one WebSocket frame payload to [`MAX_WS_FRAME_BYTES`] (UTF-8 safe). Returns
/// whether the payload was cut.
fn truncate_ws_frame_data(data: &mut String) -> bool {
    if data.len() <= MAX_WS_FRAME_BYTES {
        return false;
    }
    let (cut, _) = truncate_body(data, MAX_WS_FRAME_BYTES, BodyEncoding::Text);
    *data = cut;
    true
}

/// Enforce both the per-connection frame-count cap and the cumulative byte quota, dropping the
/// oldest frames first. Sets `frames_truncated` when any frame was dropped (for either cap).
fn enforce_ws_frame_limits(frames: &mut Vec<WsFrame>, frames_truncated: &mut bool) {
    let count_excess = frames.len().saturating_sub(MAX_WS_FRAMES_PER_ENTRY);
    if count_excess > 0 {
        frames.drain(0..count_excess);
        *frames_truncated = true;
    }
    let mut total: usize = frames.iter().map(|f| f.data.len()).sum();
    if total <= MAX_WS_CONNECTION_BYTES {
        return;
    }
    let mut excess = 0usize;
    while total > MAX_WS_CONNECTION_BYTES && excess < frames.len() {
        total = total.saturating_sub(frames[excess].data.len());
        excess += 1;
    }
    if excess > 0 {
        frames.drain(0..excess);
        *frames_truncated = true;
    }
}

/// Serialize one entry for JSONL persistence within [`MAX_PERSIST_ENTRY_BYTES`]. Oversized
/// entries first drop WS frames (marking `frames_truncated`), then drop bodies, and return
/// `None` when the snapshot line is still too large.
fn serialize_entry_for_persist(entry: &StoredEntry) -> Option<String> {
    serialize_entry_for_persist_with_limit(entry, MAX_PERSIST_ENTRY_BYTES)
}

fn serialize_entry_for_persist_with_limit(entry: &StoredEntry, max_bytes: usize) -> Option<String> {
    let mut detail = entry.to_detail();
    let json = serde_json::to_string(&detail).ok()?;
    if json.len() <= max_bytes {
        return Some(json);
    }
    if !detail.frames.is_empty() {
        detail.frames.clear();
        detail.frames_truncated = true;
        let json = serde_json::to_string(&detail).ok()?;
        if json.len() <= max_bytes {
            return Some(json);
        }
    }
    let mut dropped_body = false;
    if let Some(req) = detail.request.as_mut()
        && req.body.take().is_some()
    {
        req.body_truncated = true;
        dropped_body = true;
    }
    if let Some(resp) = detail.response.as_mut()
        && resp.body.take().is_some()
    {
        resp.body_truncated = true;
        dropped_body = true;
    }
    if dropped_body {
        let json = serde_json::to_string(&detail).ok()?;
        if json.len() <= max_bytes {
            return Some(json);
        }
    }
    None
}

/// Replace every occurrence of each secret value in `text` with [`SECRET_REDACTED_VALUE`].
pub fn redact_secret_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() && out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), SECRET_REDACTED_VALUE);
        }
    }
    out
}

fn redact_secret_bytes_in_place(bytes: &mut Vec<u8>, secret: &[u8]) -> bool {
    if secret.is_empty() {
        return false;
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    let mut changed = false;
    while index < bytes.len() {
        if bytes[index..].starts_with(secret) {
            out.extend_from_slice(SECRET_REDACTED_VALUE.as_bytes());
            index += secret.len();
            changed = true;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    if changed {
        *bytes = out;
    }
    changed
}

/// Replace configured secret byte sequences inside raw bytes with [`SECRET_REDACTED_VALUE`].
pub fn redact_secret_bytes(bytes: &mut Vec<u8>, secrets: &[String]) -> bool {
    let mut changed = false;
    for secret in secrets {
        if redact_secret_bytes_in_place(bytes, secret.as_bytes()) {
            changed = true;
        }
    }
    changed
}

/// Redact configured secret values inside a stored body string. Base64 bodies are decoded,
/// scrubbed at the byte level, and re-encoded so secrets inside binary/multipart payloads are
/// covered too.
pub fn redact_body_string(text: &mut String, encoding: BodyEncoding, secrets: &[String]) {
    if secrets.is_empty() || text.is_empty() {
        return;
    }
    match encoding {
        BodyEncoding::Text => {
            if secrets.iter().any(|s| !s.is_empty() && text.contains(s.as_str())) {
                *text = redact_secret_text(text, secrets);
            }
        }
        BodyEncoding::Base64 => match base64_decode(text) {
            Ok(mut bytes) => {
                if redact_secret_bytes(&mut bytes, secrets) {
                    *text = base64_encode(&bytes);
                }
            }
            Err(_) => {
                // Malformed/truncated base64: still try visible-substring redaction on the text.
                if secrets.iter().any(|s| !s.is_empty() && text.contains(s.as_str())) {
                    *text = redact_secret_text(text, secrets);
                }
            }
        },
    }
}

/// Recursively redact configured secret values from string leaves of a JSON value.
pub fn redact_json_secrets(value: &mut Value, secrets: &[String]) {
    if secrets.is_empty() {
        return;
    }
    match value {
        Value::String(text) => {
            if secrets.iter().any(|s| !s.is_empty() && text.contains(s.as_str())) {
                *text = redact_secret_text(text, secrets);
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_secrets(item, secrets);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_json_secrets(item, secrets);
            }
        }
        _ => {}
    }
}

/// Redact configured secrets from a [`TrafficBody`] (headers are not touched here; use
/// [`sanitize_captured_headers`] for credential headers).
pub fn redact_traffic_body(body: &mut TrafficBody, secrets: &[String]) {
    if let Some(text) = body.body.as_mut() {
        redact_body_string(text, body.body_encoding, secrets);
    }
}

/// Redact configured secrets from one WebSocket frame payload (binary/opcode-2 frames are
/// base64-encoded by CDP; decode, scrub bytes, re-encode).
pub fn redact_ws_payload(data: &str, opcode: u16, secrets: &[String]) -> String {
    if secrets.is_empty() || data.is_empty() {
        return data.to_string();
    }
    if opcode == 2
        && let Ok(mut bytes) = base64_decode(data)
        && redact_secret_bytes(&mut bytes, secrets)
    {
        return base64_encode(&bytes);
    }
    if secrets.iter().any(|s| !s.is_empty() && data.contains(s.as_str())) {
        redact_secret_text(data, secrets)
    } else {
        data.to_string()
    }
}

/// Whether a query parameter name is sensitive and its value must be masked before storage.
fn is_sensitive_url_query_key(key: &str) -> bool {
    let decoded = decode_url_component(key).to_ascii_lowercase();
    let normalized = decoded.replace('-', "_");
    if normalized.is_empty() {
        return false;
    }
    let compact = normalized.replace('_', "");
    normalized.contains("token")
        || normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("passwd")
        || normalized == "pwd"
        || normalized.contains("signature")
        || normalized == "sign"
        || normalized == "sig"
        || normalized == "auth"
        || normalized == "authorization"
        || normalized.contains("credential")
        || compact.contains("apikey")
        || normalized == "key"
        || normalized.ends_with("_key")
        || normalized.starts_with("key_")
        || normalized.contains("sessionid")
        || normalized.contains("session_id")
        || normalized.contains("ticket")
}

/// Decode `%XX` escapes (and `+` as space) for query key comparison only.
fn decode_url_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Remove `userinfo@` from `scheme://userinfo@host/...` (or `//userinfo@host/...`).
fn strip_url_userinfo(base: &str) -> String {
    let auth_start = match base.find("://") {
        Some(idx) => idx + 3,
        None if base.starts_with("//") => 2,
        None => return base.to_string(),
    };
    let rest = &base[auth_start..];
    let auth_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let Some(at) = authority.rfind('@') else {
        return base.to_string();
    };
    let mut out = String::with_capacity(base.len() - at - 1);
    out.push_str(&base[..auth_start]);
    out.push_str(&rest[at + 1..]);
    out
}

fn redact_url_query_pairs(query: &str) -> String {
    query
        .split('&')
        .map(|pair| {
            if pair.is_empty() {
                return String::new();
            }
            match pair.split_once('=') {
                Some((key, _value)) if is_sensitive_url_query_key(key) => {
                    format!("{key}={URL_REDACTED_VALUE}")
                }
                _ => pair.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Redact a URL before captured traffic stores or emits it: strips `scheme://userinfo@`
/// credentials and masks values of sensitive query keys (`token`, `api_key`, `key`,
/// `signature`, `password`, `secret`, ...) with [`URL_REDACTED_VALUE`] while keeping the URL
/// structure and non-sensitive query parameters readable. Idempotent.
pub fn redact_traffic_url(raw: &str) -> String {
    let original = raw.trim();
    if original.is_empty() {
        return String::new();
    }
    let (before_fragment, fragment) = match original.find('#') {
        Some(idx) => (&original[..idx], Some(&original[idx..])),
        None => (original, None),
    };
    let (base, query) = match before_fragment.find('?') {
        Some(idx) => (&before_fragment[..idx], Some(&before_fragment[idx + 1..])),
        None => (before_fragment, None),
    };
    let mut out = strip_url_userinfo(base);
    if let Some(query) = query {
        out.push('?');
        out.push_str(&redact_url_query_pairs(query));
    }
    if let Some(fragment) = fragment {
        out.push_str(fragment);
    }
    out
}

fn jsonl_meta_line(next_id: u64) -> String {
    serde_json::json!({ JSONL_META_KEY: { "next_id": next_id } }).to_string()
}

fn parse_jsonl_meta_next_id(line: &str) -> Option<u64> {
    let value: Value = serde_json::from_str(line).ok()?;
    value.get(JSONL_META_KEY)?.get("next_id")?.as_u64()
}

/// Atomically replace `path` with `content`: write a same-directory temp file, `sync_all`, then
/// `rename` it over `path`. On any failure the existing file at `path` is left untouched and the
/// temp file is removed.
fn write_jsonl_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("traffic.jsonl");
    let tmp = path.with_file_name(format!(
        ".{file_name}.tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Keep `next_id` inside the auto-id space (`1..MANUAL_TRAFFIC_ID_BASE`).
fn normalize_next_id(next_id: u64) -> u64 {
    next_id.max(1).min(MANUAL_TRAFFIC_ID_BASE)
}

/// Reserve the next auto traffic id, or `None` when the auto-id space is exhausted at
/// [`MANUAL_TRAFFIC_ID_BASE`] (synthetic manual ids are never collided with).
fn allocate_id(guard: &mut StoreInner) -> Option<u64> {
    guard.next_id = normalize_next_id(guard.next_id);
    if guard.next_id >= MANUAL_TRAFFIC_ID_BASE {
        return None;
    }
    let id = guard.next_id;
    guard.next_id = normalize_next_id(id.saturating_add(1));
    Some(id)
}

fn default_traffic_source() -> String {
    "browser".to_string()
}

/// Body encoding label used on the wire (`"text"` or `"base64"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BodyEncoding {
    #[default]
    Text,
    Base64,
}

impl BodyEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            BodyEncoding::Text => "text",
            BodyEncoding::Base64 => "base64",
        }
    }

    fn parse(value: Option<&Value>) -> Self {
        match value.and_then(Value::as_str) {
            Some(s) if s.eq_ignore_ascii_case("base64") => BodyEncoding::Base64,
            _ => BodyEncoding::Text,
        }
    }
}

/// Lifecycle state of one captured request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficState {
    Pending,
    Complete,
    Failed,
}

impl TrafficState {
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficState::Pending => "pending",
            TrafficState::Complete => "complete",
            TrafficState::Failed => "failed",
        }
    }
}

/// Summary row returned by `GET /api/traffic` and inside SSE `entry` payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficSummary {
    pub id: u64,
    pub key: String,
    /// Epoch milliseconds (request `timestamp_ms` when known, otherwise arrival time).
    pub time: u64,
    pub method: String,
    pub url: String,
    pub host: String,
    /// Path + query from the URL (at least `"/"`).
    pub path: String,
    pub status: Option<u16>,
    pub status_text: Option<String>,
    pub mime: Option<String>,
    /// Legacy size: `wire_bytes` when > 0, otherwise `body_bytes`.
    pub size: u64,
    /// Decoded body byte length (non-empty response body preferred, else request body; 0 when no body).
    /// WebSocket entries use the cumulative frame payload byte count.
    #[serde(default)]
    pub body_bytes: u64,
    /// Wire/encoded length (`encoded_data_length`, including chunked overhead); falls back to
    /// `body_bytes` when unknown. WebSocket entries use the cumulative frame payload byte count.
    #[serde(default)]
    pub wire_bytes: u64,
    pub duration_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub resource_type: Option<String>,
    pub state: TrafficState,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Owning project id (`None` = unattributed, e.g. a manually opened browser tab).
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub instance_key: Option<String>,
    #[serde(default = "default_traffic_source")]
    pub source: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub tab_id: Option<String>,
}

/// Request or response headers + body block inside [`TrafficDetail`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficBody {
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub body_encoding: BodyEncoding,
    pub body_truncated: bool,
    /// True when the body could not be captured at all (e.g. request postData unavailable).
    #[serde(default)]
    pub body_unavailable: bool,
    /// True when the captured body is incomplete (some bytes were not captured, e.g. Chrome
    /// CDP omits multipart file contents even though `Content-Length` reports the full length).
    #[serde(default)]
    pub body_partial: bool,
}

/// One captured WebSocket frame (`frames` element in `TrafficDetail`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WsFrame {
    pub time: u64,
    pub direction: String,
    pub opcode: u16,
    pub data: String,
    #[serde(default)]
    pub truncated: bool,
}

/// Full detail returned by `GET /api/traffic/{id}` (Summary fields flattened at top level).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficDetail {
    #[serde(flatten)]
    pub summary: TrafficSummary,
    pub request: Option<TrafficBody>,
    pub response: Option<TrafficBody>,
    pub error: Option<String>,
    #[serde(default)]
    pub frames: Vec<WsFrame>,
    /// True when this connection produced more than [`MAX_WS_FRAMES_PER_ENTRY`] frames or more
    /// than [`MAX_WS_CONNECTION_BYTES`] of retained frame payload and the oldest frames were
    /// dropped (so `frames.len() == MAX_WS_FRAMES_PER_ENTRY` means "capped", not "exactly this
    /// many frames in total").
    #[serde(default)]
    pub frames_truncated: bool,
    #[serde(default)]
    pub replayed_from: Option<u64>,
}

impl std::ops::Deref for TrafficDetail {
    type Target = TrafficSummary;
    fn deref(&self) -> &Self::Target {
        &self.summary
    }
}

/// SSE payload: `{"type":"traffic","action":"new"|"update"|"clear","entry"?: ...}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficStreamEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<TrafficSummary>,
}

/// Ring buffer / capture settings for [`TrafficStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub max_body_bytes: usize,
    pub script_max_body_bytes: usize,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            enabled: crate::config::DEFAULT_TRAFFIC_ENABLED,
            max_entries: crate::config::DEFAULT_TRAFFIC_MAX_ENTRIES,
            max_body_bytes: crate::config::DEFAULT_TRAFFIC_MAX_BODY_BYTES,
            script_max_body_bytes: crate::config::DEFAULT_TRAFFIC_SCRIPT_MAX_BODY_BYTES,
        }
    }
}

impl TrafficConfig {
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        Self {
            enabled: cfg.traffic_enabled,
            max_entries: cfg.traffic_max_entries,
            max_body_bytes: cfg.traffic_max_body_bytes,
            script_max_body_bytes: cfg.traffic_script_max_body_bytes,
        }
    }
}

/// Complete exchange recorded through [`TrafficStore::record_exchange`].
///
/// Covers agent-initiated traffic (`source: "agent"`: `web_fetch` and the bash/skill local
/// capture proxy) while leaving browser and repeater ingestion untouched. Bodies are capped
/// again inside the store using [`TrafficConfig::max_body_bytes`] /
/// [`TrafficConfig::script_max_body_bytes`]. Use `..NewTrafficExchange::default()` to omit
/// optional fields.
#[derive(Debug, Clone, PartialEq)]
pub struct NewTrafficExchange {
    /// Source label (`"agent"`, `"browser"`, `"repeater"`, ...).
    pub source: String,
    pub owner: Option<String>,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    pub instance_key: Option<String>,
    pub tab_id: Option<String>,
    /// Optional correlation key: an existing key updates that entry (`update` SSE) instead of
    /// allocating a new one (generated as `<source>-<id>` when empty).
    pub key: Option<String>,
    pub time: Option<u64>,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub status_text: Option<String>,
    pub mime: Option<String>,
    pub resource_type: Option<String>,
    pub state: TrafficState,
    pub duration_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub request: Option<TrafficBody>,
    pub response: Option<TrafficBody>,
    /// Full decoded request body length before capture truncation.
    pub request_body_bytes: Option<u64>,
    /// Full decoded response body length before capture truncation.
    pub response_body_bytes: Option<u64>,
    /// Wire/encoded body length (falls back to body bytes when absent).
    pub wire_bytes: Option<u64>,
    pub error: Option<String>,
    pub replayed_from: Option<u64>,
    pub frames: Vec<WsFrame>,
}

impl Default for NewTrafficExchange {
    fn default() -> Self {
        Self {
            source: AGENT_TRAFFIC_SOURCE.to_string(),
            owner: None,
            session_id: None,
            project_id: None,
            instance_key: None,
            tab_id: None,
            key: None,
            time: None,
            method: "GET".to_string(),
            url: String::new(),
            status: None,
            status_text: None,
            mime: None,
            resource_type: None,
            state: TrafficState::Complete,
            duration_ms: None,
            ttfb_ms: None,
            request: None,
            response: None,
            request_body_bytes: None,
            response_body_bytes: None,
            wire_bytes: None,
            error: None,
            replayed_from: None,
            frames: Vec::new(),
        }
    }
}

fn owner_tag(caller_id: Option<&str>, suffix: &str) -> Option<String> {
    let caller = caller_id.map(str::trim).filter(|c| !c.is_empty()).unwrap_or("main");
    Some(format!("{caller}:{suffix}"))
}

/// Sidecar-owner-compatible web_fetch owner (`"{caller_id}:web-fetch"`, `main` fallback).
pub fn web_fetch_owner(caller_id: Option<&str>) -> String {
    owner_tag(caller_id, WEB_FETCH_OWNER_SUFFIX).unwrap_or_default()
}

/// Per-command shell capture proxy owner (`"{caller_id}:bash-proxy"`, `main` fallback).
pub fn bash_proxy_owner(caller_id: Option<&str>) -> String {
    owner_tag(caller_id, BASH_PROXY_OWNER_SUFFIX).unwrap_or_default()
}

/// Headers whose values must never be persisted in agent-captured traffic.
pub fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-access-token"
            | "api-key"
    )
}

/// Build a bounded, credential-redacted header map from `(name, value)` pairs.
/// Duplicate names (case-insensitive) are joined with `", "`.
pub fn sanitize_captured_headers<I>(headers: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        if out.len() >= MAX_CAPTURED_HEADERS {
            break;
        }
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let masked = is_sensitive_header(name);
        let value = if masked {
            REDACTED_HEADER_VALUE.to_string()
        } else {
            truncate_header_value(&value)
        };
        if let Some(existing_key) = out.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned() {
            if let Some(existing) = out.get_mut(&existing_key) {
                if !existing.is_empty() && existing != REDACTED_HEADER_VALUE {
                    existing.push_str(", ");
                    existing.push_str(&value);
                }
            }
        } else {
            out.insert(name.to_string(), value);
        }
    }
    out
}

fn truncate_header_value(value: &str) -> String {
    if value.len() <= MAX_CAPTURED_HEADER_VALUE_BYTES {
        return value.to_string();
    }
    let mut end = MAX_CAPTURED_HEADER_VALUE_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = value[..end].to_string();
    truncated.push_str("…[truncated]");
    truncated
}

/// Build a bounded [`TrafficBody`] from captured raw bytes. Textual MIME types and valid
/// UTF-8 payloads are stored as `text`; other bytes are base64-encoded. `full_decoded_len`
/// is the complete body length before capture truncation (used to set `body_truncated`).
pub fn build_body_from_bytes(
    headers: BTreeMap<String, String>,
    bytes: &[u8],
    full_decoded_len: u64,
    mime: Option<&str>,
    max_body: usize,
    incoming_truncated: bool,
) -> TrafficBody {
    let take = bytes.len().min(max_body.max(1));
    let raw = &bytes[..take];
    let cut = take < bytes.len()
        || incoming_truncated
        || full_decoded_len > bytes.len() as u64;
    let (text, encoding) = if is_textual_mime(mime) || std::str::from_utf8(raw).is_ok() {
        // Never cut a multi-byte UTF-8 sequence in half: `from_utf8_lossy` would insert U+FFFD,
        // inflating the stored byte length and desynchronising pagination offsets.
        match std::str::from_utf8(raw) {
            Ok(s) => (s.to_string(), BodyEncoding::Text),
            Err(err) if err.error_len().is_none() => {
                let valid = &raw[..err.valid_up_to()];
                (String::from_utf8_lossy(valid).into_owned(), BodyEncoding::Text)
            }
            Err(_) => (String::from_utf8_lossy(raw).into_owned(), BodyEncoding::Text),
        }
    } else {
        (base64_encode(raw), BodyEncoding::Base64)
    };
    let mut body = TrafficBody {
        headers,
        body: Some(text),
        body_encoding: encoding,
        body_truncated: cut,
        body_unavailable: false,
        body_partial: false,
    };
    // Second-pass secret redaction for captured bytes (fetch / shell proxy / any builder).
    redact_traffic_body(&mut body, &redaction_secrets());
    body
}

fn header_value_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Infer a CDP-style `resource_type` from response MIME and URL path/extension. Returns
/// `Some("Document")` for HTML, `Some("XHR")` for JSON/XML/plain data, and so on.
pub fn infer_resource_type(mime: Option<&str>, url: &str) -> Option<String> {
    let m = mime
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
        .unwrap_or_default();
    let path = split_host_path(url).1;
    let ext = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let kind = if m.contains("html") || m.contains("xhtml") {
        "Document"
    } else if m.contains("javascript") || m.contains("ecmascript") {
        "Script"
    } else if m.contains("css") {
        "Stylesheet"
    } else if m.starts_with("image/") {
        "Image"
    } else if m.starts_with("font/") || m.contains("font") {
        "Font"
    } else if m.starts_with("audio/") || m.starts_with("video/") {
        "Media"
    } else if m.contains("json") || m.contains("xml") || m.contains("graphql") {
        "XHR"
    } else if matches!(m.as_str(), "text/plain" | "text/markdown") {
        "Document"
    } else if m.starts_with("text/") {
        "XHR"
    } else {
        match ext.as_str() {
            "html" | "htm" | "xhtml" => "Document",
            "js" | "mjs" | "cjs" => "Script",
            "css" => "Stylesheet",
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "bmp" | "avif" => "Image",
            "woff" | "woff2" | "ttf" | "otf" | "eot" => "Font",
            "mp4" | "webm" | "mp3" | "wav" | "ogg" | "m4a" => "Media",
            "json" | "xml" | "graphql" | "rss" | "atom" => "XHR",
            "txt" | "md" | "markdown" => "Document",
            _ => "Other",
        }
    };
    Some(kind.to_string())
}

fn cap_captured_body(mut body: TrafficBody, max_body: usize) -> TrafficBody {
    if let Some(text) = body.body.as_deref()
        && text.len() > max_body
    {
        let (truncated, cut) = truncate_body(text, max_body, body.body_encoding);
        body.body = Some(truncated);
        body.body_truncated = body.body_truncated || cut;
    }
    body
}

/// Query filters for `TrafficStore::query` (all applied conjunctively).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficFilter {
    pub since: Option<u64>,
    pub limit: usize,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub host: Option<String>,
    pub q: Option<String>,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
    /// Select entries without an owning project (`project_id = None`). Takes precedence over
    /// `project_id` (matching `GET /api/vulns?unassigned=true`).
    pub unassigned: bool,
    pub owner: Option<String>,
    /// Exact source filter (`"agent"`, `"browser"`, `"repeater"`, ...).
    pub source: Option<String>,
}

impl Default for TrafficFilter {
    fn default() -> Self {
        Self {
            since: None,
            limit: 500,
            method: None,
            status: None,
            host: None,
            q: None,
            session_id: None,
            project_id: None,
            unassigned: false,
            owner: None,
            source: None,
        }
    }
}

impl TrafficFilter {
    /// Whether one summary matches this filter (exact same semantics as [`TrafficStore::query`]).
    /// Used by the filtered traffic SSE stream to decide which live events to forward.
    pub fn matches_summary(&self, summary: &TrafficSummary) -> bool {
        CompiledTrafficFilter::compile(self).matches(summary)
    }
}

/// Pre-lowercased view of a [`TrafficFilter`] shared by `query` / `query_page` / `query_details`
/// so every list API applies identical filter semantics without cloning full bodies.
struct CompiledTrafficFilter<'a> {
    since: Option<u64>,
    method: Option<&'a str>,
    status: Option<u16>,
    host: Option<String>,
    q: Option<String>,
    session_id: Option<&'a str>,
    project_id: Option<&'a str>,
    unassigned: bool,
    owner: Option<&'a str>,
    source: Option<&'a str>,
}

impl<'a> CompiledTrafficFilter<'a> {
    fn compile(filter: &'a TrafficFilter) -> Self {
        Self {
            since: filter.since,
            method: filter.method.as_deref().filter(|m| !m.is_empty()),
            status: filter.status,
            host: filter.host.as_deref().filter(|h| !h.is_empty()).map(str::to_lowercase),
            q: filter.q.as_deref().filter(|q| !q.is_empty()).map(str::to_lowercase),
            session_id: filter.session_id.as_deref().filter(|s| !s.is_empty()),
            project_id: filter.project_id.as_deref().map(str::trim).filter(|p| !p.is_empty()),
            unassigned: filter.unassigned,
            owner: filter.owner.as_deref().filter(|o| !o.is_empty()),
            source: filter.source.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        }
    }

    fn matches(&self, s: &TrafficSummary) -> bool {
        if let Some(since) = self.since
            && s.id <= since
        {
            return false;
        }
        if let Some(m) = self.method
            && !s.method.eq_ignore_ascii_case(m)
        {
            return false;
        }
        if let Some(st) = self.status
            && s.status != Some(st)
        {
            return false;
        }
        if let Some(h) = &self.host
            && !s.host.to_lowercase().contains(h.as_str())
        {
            return false;
        }
        if let Some(q) = &self.q {
            // Mirrors the frontend traffic search: lowercased substring over url, path, method
            // (+ ` ws websocket` tag for WS entries), host and owner. `source` is matched as a
            // prefix (never a mid-word substring: "ws" must not match every "browser" entry).
            let is_ws = s
                .resource_type
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("WebSocket"))
                || (s.resource_type.is_none() && s.method.eq_ignore_ascii_case("WS"));
            let ws_tag = if is_ws { " ws websocket" } else { "" };
            let owner = s.owner.as_deref().unwrap_or("");
            let haystack = format!(
                "{}\n{}\n{}{}\n{}\n{}",
                s.url, s.path, s.method, ws_tag, s.host, owner
            )
            .to_lowercase();
            let source_matches = s.source.to_lowercase().starts_with(q.as_str());
            if !haystack.contains(q.as_str()) && !source_matches {
                return false;
            }
        }
        if let Some(sid) = self.session_id
            && s.session_id.as_deref() != Some(sid)
        {
            return false;
        }
        if self.unassigned {
            if s.project_id.is_some() {
                return false;
            }
        } else if let Some(pid) = self.project_id
            && s.project_id.as_deref() != Some(pid)
        {
            return false;
        }
        if let Some(o) = self.owner
            && s.owner.as_deref() != Some(o)
        {
            return false;
        }
        if let Some(src) = self.source
            && s.source != src
        {
            return false;
        }
        true
    }
}

struct StoredEntry {
    summary: TrafficSummary,
    request: Option<TrafficBody>,
    response: Option<TrafficBody>,
    encoded_data_length: Option<u64>,
    /// Full decoded request body length when supplied by the sidecar (`body_bytes`).
    request_body_bytes: Option<u64>,
    /// Full decoded response body length when supplied by the sidecar (`body_bytes`).
    response_body_bytes: Option<u64>,
    error: Option<String>,
    frames: Vec<WsFrame>,
    frames_truncated: bool,
    replayed_from: Option<u64>,
    ws_total_bytes: u64,
}

/// Decoded byte length of a stored (possibly truncated) body string.
/// Base64 bodies are decoded first; malformed trailing groups fall back to an estimate.
pub fn decoded_body_len(body: &TrafficBody) -> u64 {
    let Some(text) = body.body.as_deref() else {
        return 0;
    };
    match body.body_encoding {
        BodyEncoding::Text => text.len() as u64,
        BodyEncoding::Base64 => base64_decode(text)
            .map(|bytes| bytes.len() as u64)
            .unwrap_or_else(|_| {
                let chars = text
                    .bytes()
                    .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
                    .count();
                (chars * 3 / 4) as u64
            }),
    }
}

fn effective_body_bytes(request: Option<&TrafficBody>, response: Option<&TrafficBody>) -> u64 {
    // An empty (0-byte) response body must not mask the request body's bytes.
    let response_len = response
        .filter(|r| r.body.is_some())
        .map(decoded_body_len)
        .unwrap_or(0);
    if response_len > 0 {
        return response_len;
    }
    request
        .filter(|r| r.body.is_some())
        .map(decoded_body_len)
        .unwrap_or(0)
}

impl StoredEntry {
    fn to_detail(&self) -> TrafficDetail {
        TrafficDetail {
            summary: self.summary.clone(),
            request: self.request.clone(),
            response: self.response.clone(),
            error: self.error.clone(),
            frames: self.frames.clone(),
            frames_truncated: self.frames_truncated,
            replayed_from: self.replayed_from,
        }
    }

    fn from_detail(d: TrafficDetail) -> Self {
        let mut summary = d.summary;
        let request = d.request;
        let response = d.response;
        let is_ws = summary.method == "WS"
            || summary.key.starts_with("ws:")
            || summary.resource_type.as_deref() == Some("WebSocket");
        let mut ws_total_bytes = 0u64;
        if is_ws {
            ws_total_bytes = summary.size;
            summary.body_bytes = ws_total_bytes;
            summary.wire_bytes = ws_total_bytes;
            summary.size = ws_total_bytes;
        } else if summary.body_bytes == 0 && summary.wire_bytes == 0 {
            // Migrate old persisted entries: derive decoded body length from stored bodies and
            // treat the previous `size` as the wire length when a response was captured; fall back
            // to the decoded body length when no wire length is known.
            let body = effective_body_bytes(request.as_ref(), response.as_ref());
            let wire = if response.is_some() && summary.size > 0 {
                summary.size
            } else {
                body
            };
            summary.body_bytes = body;
            summary.wire_bytes = wire;
            summary.size = if wire > 0 { wire } else { body };
        } else {
            summary.size = if summary.wire_bytes > 0 {
                summary.wire_bytes
            } else {
                summary.body_bytes
            };
        }
        let encoded_data_length = if response.is_some() && summary.wire_bytes > 0 {
            Some(summary.wire_bytes)
        } else {
            None
        };
        let request_body_len = request
            .as_ref()
            .filter(|r| r.body.is_some())
            .map(decoded_body_len)
            .unwrap_or(0);
        let response_body_len = response
            .as_ref()
            .filter(|r| r.body.is_some())
            .map(decoded_body_len)
            .unwrap_or(0);
        // Keep a payload-provided response length only when the response actually has a body;
        // otherwise `summary.body_bytes` may describe the request body (empty-response fallback).
        let request_body_bytes = if response.is_none() && summary.body_bytes > 0 {
            Some(summary.body_bytes)
        } else if request_body_len > 0 {
            Some(request_body_len)
        } else {
            None
        };
        let response_body_bytes = if response_body_len > 0 {
            Some(summary.body_bytes.max(response_body_len))
        } else {
            None
        };
        Self {
            summary,
            request,
            response,
            encoded_data_length,
            request_body_bytes,
            response_body_bytes,
            error: d.error,
            frames: d.frames,
            frames_truncated: d.frames_truncated,
            replayed_from: d.replayed_from,
            ws_total_bytes,
        }
    }

    fn refresh_size(&mut self) {
        if self.ws_total_bytes > 0
            || self.summary.method == "WS"
            || self.summary.key.starts_with("ws:")
            || self.summary.resource_type.as_deref() == Some("WebSocket")
        {
            self.summary.body_bytes = self.ws_total_bytes;
            self.summary.wire_bytes = self.ws_total_bytes;
            self.summary.size = self.ws_total_bytes;
            return;
        }
        let request_bytes = self
            .request_body_bytes
            .filter(|n| *n > 0)
            .or_else(|| {
                self.request
                    .as_ref()
                    .and_then(|r| r.body.as_ref().map(|_| decoded_body_len(r)))
            });
        let response_bytes = self
            .response_body_bytes
            .filter(|n| *n > 0)
            .or_else(|| {
                self.response
                    .as_ref()
                    .and_then(|r| r.body.as_ref().map(|_| decoded_body_len(r)))
            });
        // Prefer a non-empty response body; an empty response (`body_bytes == 0`) falls back to
        // the request body so the request payload is not reported as 0 bytes.
        let body = response_bytes
            .filter(|n| *n > 0)
            .or(request_bytes.filter(|n| *n > 0))
            .unwrap_or(0);
        let encoded = self.encoded_data_length.filter(|n| *n > 0).unwrap_or(0);
        let wire = if encoded > 0 { encoded } else { body };
        self.summary.body_bytes = body;
        self.summary.wire_bytes = wire;
        self.summary.size = if wire > 0 { wire } else { body };
    }
}

#[derive(Default)]
struct StoreInner {
    next_id: u64,
    entries: VecDeque<(u64, StoredEntry)>,
    by_key: HashMap<String, u64>,
    file: Option<std::fs::File>,
    /// Appended JSONL snapshot lines since the last full atomic rewrite.
    appends_since_rewrite: u32,
    /// Approximate current JSONL file size in bytes (informational).
    persist_bytes: u64,
    /// Bytes appended since the last full rewrite (size-triggered compaction). Using growth
    /// since the rewrite — not the absolute file size — avoids re-rewriting a compacted
    /// snapshot forever when the live working set itself is larger than the threshold.
    appended_bytes: u64,
}

/// Whether the append-only JSONL should be compacted. Size triggering is based on bytes
/// appended since the last rewrite, never on the absolute file size of the already-compacted
/// snapshot (a working set larger than the threshold would otherwise rewrite on every append).
fn should_rewrite_snapshot(appends_since_rewrite: u32, appended_bytes: u64) -> bool {
    appends_since_rewrite >= PERSIST_REWRITE_AFTER_APPENDS
        || appended_bytes >= PERSIST_MAX_FILE_BYTES
}

impl StoreInner {
    /// Keep `entries` sorted by ascending `id` (the store relies on this for newest-first
    /// `iter().rev()` queries and deterministic eviction).
    fn insert_entry_ordered(&mut self, id: u64, entry: StoredEntry) {
        if self.entries.back().is_none_or(|(last_id, _)| *last_id < id) {
            self.entries.push_back((id, entry));
            return;
        }
        let pos = self.entries.partition_point(|(eid, _)| *eid < id);
        self.entries.insert(pos, (id, entry));
    }

    /// Evict the oldest entries until `len() < max_entries`, removing their `by_key` mappings.
    fn evict_for_capacity(&mut self, max_entries: usize) {
        let mut evicted: Vec<(String, u64)> = Vec::new();
        while self.entries.len() >= max_entries {
            match self.entries.pop_front() {
                Some((old_id, old_entry)) => evicted.push((old_entry.summary.key, old_id)),
                None => break,
            }
        }
        for (old_key, old_id) in evicted {
            if self.by_key.get(&old_key) == Some(&old_id) {
                self.by_key.remove(&old_key);
            }
        }
    }
}

/// Thread-safe traffic store (ring buffer keyed by request/socket `key` + optional JSONL).
pub struct TrafficStore {
    config: TrafficConfig,
    persist_path: Option<PathBuf>,
    inner: StdMutex<StoreInner>,
    events: broadcast::Sender<TrafficStreamEvent>,
}

impl std::fmt::Debug for TrafficStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficStore")
            .field("config", &self.config)
            .field("persist_path", &self.persist_path)
            .finish()
    }
}

/// Default JSONL path (`<oxsy_home>/traffic/traffic.jsonl`).
pub fn default_traffic_persist_path() -> PathBuf {
    match crate::config::oxsy_home_dir() {
        Some(home) => home.join("traffic").join("traffic.jsonl"),
        None => std::env::temp_dir().join("oxsy-traffic").join("traffic.jsonl"),
    }
}

impl TrafficStore {
    pub fn new(config: TrafficConfig) -> Self {
        // Size the broadcast ring so a bulk reset (`clear` + remaining entries) fits without
        // lagging live SSE subscribers at the default `max_entries`.
        let event_cap = TRAFFIC_EVENT_CHANNEL_CAP
            .max(config.max_entries.min(MAX_EVENT_CHANNEL_CAP.saturating_sub(64)).saturating_add(64));
        Self {
            config,
            persist_path: None,
            inner: StdMutex::new(StoreInner { next_id: 1, ..StoreInner::default() }),
            events: broadcast::channel(event_cap).0,
        }
    }

    pub fn from_config(cfg: &crate::config::Config) -> Self {
        Self::new(TrafficConfig::from_config(cfg))
    }

    /// Attach a JSONL persistence path and load existing entries from it (dedup by `key`,
    /// newest `max_entries` by `id`, `next_id = max_id + 1`, then compact the file).
    pub fn with_persist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.persist_path = Some(path.into());
        self.load_persisted();
        self
    }

    pub fn persist_path(&self) -> Option<&Path> {
        self.persist_path.as_deref()
    }

    fn load_persisted(&mut self) {
        let Some(path) = &self.persist_path else { return };
        let Ok(file) = std::fs::File::open(path) else { return };
        let reader = std::io::BufReader::new(file);
        let mut by_key: HashMap<String, TrafficDetail> = HashMap::new();
        let mut persisted_next_id = 0u64;
        for line in reader.lines() {
            let Ok(line) = line else {
                // Stop on IO errors instead of spinning on a non-advancing reader.
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains(JSONL_META_KEY)
                && let Some(next_id) = parse_jsonl_meta_next_id(trimmed)
            {
                persisted_next_id = persisted_next_id.max(next_id);
                continue;
            }
            if let Ok(mut detail) = serde_json::from_str::<TrafficDetail>(trimmed) {
                if detail.summary.id >= MANUAL_TRAFFIC_ID_BASE {
                    // Never let persisted/foreign rows collide with the synthetic manual-id range.
                    tracing::debug!(
                        id = detail.summary.id,
                        "skipping persisted traffic entry inside manual synthetic id range"
                    );
                    continue;
                }
                if is_inline_data_url(&detail.summary.url) {
                    continue;
                }
                // Migrate legacy rows: strip userinfo / mask sensitive query values on load.
                let redacted = redact_traffic_url(&detail.summary.url);
                if redacted != detail.summary.url {
                    let (host, path) = split_host_path(&redacted);
                    detail.summary.url = redacted;
                    detail.summary.host = host;
                    detail.summary.path = path;
                }
                // Deduplicate by `key`: keep the snapshot with the highest `id` (later line wins
                // on equal ids). A stale/out-of-order lower-id line must never shadow a newer
                // snapshot of the same request key.
                let replace = match by_key.get(&detail.summary.key) {
                    None => true,
                    Some(existing) => detail.summary.id >= existing.summary.id,
                };
                if replace {
                    by_key.insert(detail.summary.key.clone(), detail);
                }
            }
        }
        let mut all: Vec<TrafficDetail> = by_key.into_values().collect();
        all.sort_by_key(|d| d.summary.id);
        let max_id = all.iter().map(|d| d.summary.id).max().unwrap_or(0);
        let keep_from = all.len().saturating_sub(self.config.max_entries);
        let kept = &all[keep_from..];

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.entries.clear();
        guard.by_key.clear();
        for d in kept {
            let id = d.summary.id;
            guard.by_key.insert(d.summary.key.clone(), id);
            guard.entries.push_back((id, StoredEntry::from_detail(d.clone())));
        }
        guard.next_id = normalize_next_id(max_id.saturating_add(1).max(persisted_next_id));

        // Compact on disk atomically so snapshot lines do not accumulate across restarts and a
        // failed rewrite never truncates the previous snapshot.
        let mut content = String::new();
        for (_, entry) in &guard.entries {
            if let Some(json) = serialize_entry_for_persist(entry) {
                content.push_str(&json);
                content.push('\n');
            }
        }
        content.push_str(&jsonl_meta_line(guard.next_id));
        content.push('\n');
        if let Err(err) = write_jsonl_atomic(path, &content) {
            tracing::warn!(
                path = %path.display(),
                %err,
                "failed to compact traffic JSONL; keeping existing file"
            );
        }
        guard.file = std::fs::OpenOptions::new().create(true).append(true).open(path).ok();
        guard.appends_since_rewrite = 0;
        guard.persist_bytes = content.len() as u64;
        guard.appended_bytes = 0;
    }

    /// Append one snapshot line and periodically rewrite/compact the JSONL file so superseded
    /// snapshots cannot grow the file without bound.
    fn persist_entry_locked(guard: &mut StoreInner, path: &Option<PathBuf>, idx: usize) {
        let Some(path_buf) = path else { return };
        let Some((_, entry)) = guard.entries.get(idx) else { return };
        let Some(json) = serialize_entry_for_persist(entry) else {
            tracing::debug!(
                key = %entry.summary.key,
                "skipping oversized traffic entry for JSONL persistence"
            );
            return;
        };
        if guard.file.is_none() {
            if let Some(parent) = path_buf.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::OpenOptions::new().create(true).append(true).open(path_buf) {
                Ok(f) => {
                    guard.persist_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
                    guard.file = Some(f);
                }
                Err(err) => {
                    tracing::debug!(path = %path_buf.display(), %err, "cannot open traffic JSONL for append");
                    return;
                }
            }
        }
        let line_len = json.len() as u64 + 1;
        if let Some(file) = guard.file.as_mut() {
            if let Err(err) = writeln!(file, "{json}") {
                tracing::debug!(%err, "failed to write traffic JSONL line");
            } else {
                guard.appends_since_rewrite = guard.appends_since_rewrite.saturating_add(1);
                guard.persist_bytes = guard.persist_bytes.saturating_add(line_len);
                guard.appended_bytes = guard.appended_bytes.saturating_add(line_len);
            }
        }
        if should_rewrite_snapshot(guard.appends_since_rewrite, guard.appended_bytes) {
            Self::rewrite_snapshot(guard, path);
        }
    }

    pub fn config(&self) -> TrafficConfig {
        self.config
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TrafficStreamEvent> {
        self.events.subscribe()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Ingest a sidecar `traffic` HTTP notification `params` object (untagged legacy entry).
    pub fn handle_notification(&self, params: &Value) -> bool {
        self.handle_notification_tagged(params, None, None)
    }

    /// Like [`TrafficStore::handle_notification`] with an explicit owning project.
    pub fn handle_notification_for_project(
        &self,
        params: &Value,
        session_id: Option<&str>,
        instance_key: Option<&str>,
        project_id: Option<&str>,
    ) -> bool {
        self.ingest_http(params, session_id, instance_key, project_id)
    }

    /// Ingest an HTTP `traffic` notification tagged with the pool instance's `session_id`
    /// and `instance_key` (pool key).
    pub fn handle_notification_tagged(
        &self,
        params: &Value,
        session_id: Option<&str>,
        instance_key: Option<&str>,
    ) -> bool {
        self.ingest_http(params, session_id, instance_key, None)
    }

    fn ingest_http(
        &self,
        params: &Value,
        session_id: Option<&str>,
        instance_key: Option<&str>,
        project_id: Option<&str>,
    ) -> bool {
        if !self.config.enabled {
            return false;
        }
        let Some(key) = params.get("key").and_then(Value::as_str).filter(|k| !k.is_empty()) else {
            return false;
        };
        let Some(phase) = params.get("phase").and_then(Value::as_str) else {
            return false;
        };
        if !matches!(phase, "request" | "response" | "failed") {
            return false;
        }
        if let Some(url) = params
            .get("request")
            .and_then(|r| r.get("url"))
            .and_then(Value::as_str)
            .or_else(|| {
                params
                    .get("response")
                    .and_then(|r| r.get("url"))
                    .and_then(Value::as_str)
            })
            && is_inline_data_url(url)
        {
            return false;
        }
        let tcfg = self.config;
        let max_entries = self.config.max_entries;
        if max_entries == 0 {
            return false;
        }
        let (p_owner, p_tab_id) = owner_tab_from_params(params);

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let existing_id = guard
            .by_key
            .get(key)
            .copied()
            .filter(|id| guard.entries.iter().any(|(entry_id, _)| entry_id == id));
        if existing_id.is_none() && guard.by_key.contains_key(key) {
            // Stale mapping (entry was evicted/removed): allocate a fresh id instead of
            // re-inserting the evicted id at the tail out of order.
            guard.by_key.remove(key);
        }
        if let Some(eid) = existing_id
            && guard
                .entries
                .iter()
                .find(|(entry_id, _)| *entry_id == eid)
                .is_some_and(|(_, entry)| is_inline_data_url(&entry.summary.url))
        {
            return false;
        }

        let (id, is_new) = match existing_id {
            Some(id) => (id, false),
            None => {
                let Some(id) = allocate_id(&mut guard) else {
                    return false;
                };
                guard.evict_for_capacity(max_entries);
                guard.by_key.insert(key.to_string(), id);
                (id, true)
            }
        };

        let idx = match guard.entries.iter().position(|(entry_id, _)| *entry_id == id) {
            Some(idx) => {
                let (_, entry) = &mut guard.entries[idx];
                apply_phase(entry, phase, params, &tcfg);
                apply_tags(entry, session_id, instance_key);
                apply_project_tag(entry, project_id);
                apply_owner_tab_tags(entry, p_owner.as_deref(), p_tab_id.as_deref());
                idx
            }
            None => {
                let mut entry = StoredEntry {
                    summary: TrafficSummary {
                        id,
                        key: key.to_string(),
                        time: now_unix_ms(),
                        method: "GET".to_string(),
                        url: String::new(),
                        host: String::new(),
                        path: "/".to_string(),
                        status: None,
                        status_text: None,
                        mime: None,
                        size: 0,
                        body_bytes: 0,
                        wire_bytes: 0,
                        duration_ms: None,
                        ttfb_ms: None,
                        resource_type: None,
                        state: TrafficState::Pending,
                        session_id: session_id.map(str::to_string),
                        project_id: project_id.map(str::to_string),
                        instance_key: instance_key.map(str::to_string),
                        source: "browser".to_string(),
                        owner: p_owner.clone(),
                        tab_id: p_tab_id.clone(),
                    },
                    request: None,
                    response: None,
                    encoded_data_length: None,
                    request_body_bytes: None,
                    response_body_bytes: None,
                    error: None,
                    frames: Vec::new(),
                    frames_truncated: false,
                    replayed_from: None,
                    ws_total_bytes: 0,
                };
                apply_phase(&mut entry, phase, params, &tcfg);
                apply_tags(&mut entry, session_id, instance_key);
                guard.insert_entry_ordered(id, entry);
                guard.entries.iter().position(|(entry_id, _)| *entry_id == id).unwrap_or(0)
            }
        };

        let summary = guard.entries[idx].1.summary.clone();
        Self::persist_entry_locked(&mut guard, &self.persist_path, idx);
        drop(guard);
        let _ = self.events.send(TrafficStreamEvent {
            event_type: "traffic".to_string(),
            action: if is_new { "new" } else { "update" }.to_string(),
            entry: Some(summary),
        });
        true
    }

    /// Ingest a sidecar `traffic_ws` notification, merging by `socket_key` into one connection
    /// entry (`key` = `ws:<socket_key>`, `method` = `"WS"`, `resource_type` = `"WebSocket"`).
    pub fn handle_ws_notification(
        &self,
        params: &Value,
        session_id: Option<&str>,
        instance_key: Option<&str>,
    ) -> bool {
        self.ingest_ws(params, session_id, instance_key, None)
    }

    /// Like [`TrafficStore::handle_ws_notification`] with an explicit owning project.
    pub fn handle_ws_notification_for_project(
        &self,
        params: &Value,
        session_id: Option<&str>,
        instance_key: Option<&str>,
        project_id: Option<&str>,
    ) -> bool {
        self.ingest_ws(params, session_id, instance_key, project_id)
    }

    fn ingest_ws(
        &self,
        params: &Value,
        session_id: Option<&str>,
        instance_key: Option<&str>,
        project_id: Option<&str>,
    ) -> bool {
        if !self.config.enabled || self.config.max_entries == 0 {
            return false;
        }
        let Some(socket_key) = params
            .get("socket_key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty())
        else {
            return false;
        };
        let key = format!("ws:{socket_key}");
        let ts = params
            .get("timestamp_ms")
            .and_then(Value::as_u64)
            .unwrap_or_else(now_unix_ms);
        let direction = params
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("received")
            .to_string();
        let opcode = params.get("opcode").and_then(Value::as_u64).unwrap_or(1) as u16;
        let raw_data = params.get("data").and_then(Value::as_str).unwrap_or("");
        // Redact configured secret values from WS payloads (text and base64-encoded binary).
        let secrets = redaction_secrets();
        let mut data = redact_ws_payload(raw_data, opcode, &secrets);
        let mut truncated = params.get("truncated").and_then(Value::as_bool).unwrap_or(false)
            || params
                .get("bytes_truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if truncate_ws_frame_data(&mut data) {
            truncated = true;
        }
        let data_len = data.len() as u64;
        let summary_url = redact_traffic_url(params.get("url").and_then(Value::as_str).unwrap_or(""));
        let url_param = (!summary_url.is_empty()).then_some(summary_url);
        let (p_owner, p_tab_id) = owner_tab_from_params(params);
        let max_entries = self.config.max_entries;

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let existing_id = guard
            .by_key
            .get(&key)
            .copied()
            .filter(|id| guard.entries.iter().any(|(eid, _)| eid == id));
        if existing_id.is_none() && guard.by_key.contains_key(&key) {
            guard.by_key.remove(&key);
        }

        let (id, is_new) = match existing_id {
            Some(id) => (id, false),
            None => {
                let Some(id) = allocate_id(&mut guard) else {
                    return false;
                };
                guard.evict_for_capacity(max_entries);
                guard.by_key.insert(key.clone(), id);
                (id, true)
            }
        };

        let pos = guard.entries.iter().position(|(eid, _)| *eid == id);
        let idx = match pos {
            Some(idx) => {
                let (_, entry) = &mut guard.entries[idx];
                entry.frames.push(WsFrame {
                    time: ts,
                    direction,
                    opcode,
                    data,
                    truncated,
                });
                enforce_ws_frame_limits(&mut entry.frames, &mut entry.frames_truncated);
                entry.ws_total_bytes = entry.ws_total_bytes.saturating_add(data_len);
                entry.summary.size = entry.ws_total_bytes;
                entry.summary.body_bytes = entry.ws_total_bytes;
                entry.summary.wire_bytes = entry.ws_total_bytes;
                entry.summary.state = TrafficState::Complete;
                entry.summary.resource_type = Some("WebSocket".to_string());
                entry.summary.method = "WS".to_string();
                if let Some(u) = url_param.as_deref() {
                    if entry.summary.url.is_empty() {
                        let (h, p) = split_host_path(u);
                        entry.summary.url = u.to_string();
                        entry.summary.host = h;
                        entry.summary.path = p;
                    }
                }
                apply_tags(entry, session_id, instance_key);
                apply_project_tag(entry, project_id);
                apply_owner_tab_tags(entry, p_owner.as_deref(), p_tab_id.as_deref());
                idx
            }
            None => {
                let (url, host, path) = match url_param.as_deref() {
                    Some(u) => {
                        let (h, p) = split_host_path(u);
                        (u.to_string(), h, p)
                    }
                    None => (String::new(), String::new(), "/".to_string()),
                };
                let mut frames = vec![WsFrame { time: ts, direction, opcode, data, truncated }];
                let mut frames_truncated = false;
                enforce_ws_frame_limits(&mut frames, &mut frames_truncated);
                let entry = StoredEntry {
                    summary: TrafficSummary {
                        id,
                        key: key.clone(),
                        time: ts,
                        method: "WS".to_string(),
                        url,
                        host,
                        path,
                        status: Some(101),
                        status_text: Some("Switching Protocols".to_string()),
                        mime: None,
                        size: data_len,
                        body_bytes: data_len,
                        wire_bytes: data_len,
                        duration_ms: None,
                        ttfb_ms: None,
                        resource_type: Some("WebSocket".to_string()),
                        state: TrafficState::Complete,
                        session_id: session_id.map(str::to_string),
                        project_id: project_id.map(str::to_string),
                        instance_key: instance_key.map(str::to_string),
                        source: "browser".to_string(),
                        owner: p_owner.clone(),
                        tab_id: p_tab_id.clone(),
                    },
                    request: None,
                    response: None,
                    encoded_data_length: None,
                    request_body_bytes: None,
                    response_body_bytes: None,
                    error: None,
                    frames,
                    frames_truncated,
                    replayed_from: None,
                    ws_total_bytes: data_len,
                };
                guard.insert_entry_ordered(id, entry);
                guard.entries.iter().position(|(eid, _)| *eid == id).unwrap_or(0)
            }
        };

        let summary = guard.entries[idx].1.summary.clone();
        Self::persist_entry_locked(&mut guard, &self.persist_path, idx);
        drop(guard);
        let _ = self.events.send(TrafficStreamEvent {
            event_type: "traffic".to_string(),
            action: if is_new { "new" } else { "update" }.to_string(),
            entry: Some(summary),
        });
        true
    }

    /// Insert a completed Repeater replay entry (`source: "repeater"`, `replayed_from`), emit
    /// SSE `new` and return its summary (with the newly assigned `id`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_replay(
        &self,
        method: &str,
        url: &str,
        request_body: TrafficBody,
        response_body: TrafficBody,
        // Decoded full response body length before any capture truncation.
        response_body_bytes: u64,
        status: u16,
        status_text: String,
        mime: Option<String>,
        duration_ms: f64,
        replayed_from: Option<u64>,
        session_id: Option<String>,
        instance_key: Option<String>,
        project_id: Option<String>,
    ) -> TrafficSummary {
        self.record_replay_with_owner(
            method,
            url,
            request_body,
            response_body,
            response_body_bytes,
            status,
            status_text,
            mime,
            duration_ms,
            replayed_from,
            session_id,
            instance_key,
            project_id,
            None,
        )
    }

    /// Like [`TrafficStore::record_replay`] but attributes the recorded entry to `owner` (the
    /// calling agent / tab owner id; `None` when unattributed).
    ///
    /// When `max_entries == 0` (storage disabled) or the auto-id space is exhausted at
    /// [`MANUAL_TRAFFIC_ID_BASE`], nothing is stored or broadcast (`new` SSE would otherwise
    /// reference a ghost entry) and the returned summary has `id == 0`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_replay_with_owner(
        &self,
        method: &str,
        url: &str,
        mut request_body: TrafficBody,
        mut response_body: TrafficBody,
        // Decoded full response body length before any capture truncation.
        response_body_bytes: u64,
        status: u16,
        status_text: String,
        mime: Option<String>,
        duration_ms: f64,
        replayed_from: Option<u64>,
        session_id: Option<String>,
        instance_key: Option<String>,
        project_id: Option<String>,
        owner: Option<String>,
    ) -> TrafficSummary {
        let max_entries = self.config.max_entries;
        let secrets = redaction_secrets();
        // Never persist credential-bearing headers or configured secrets from replays.
        request_body.headers = sanitize_captured_headers(request_body.headers);
        response_body.headers = sanitize_captured_headers(response_body.headers);
        redact_traffic_body(&mut request_body, &secrets);
        redact_traffic_body(&mut response_body, &secrets);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let allocated = if max_entries > 0 { allocate_id(&mut guard) } else { None };
        let stored = allocated.is_some();
        let id = allocated.unwrap_or(0);

        if stored {
            guard.evict_for_capacity(max_entries);
        }

        let url = redact_traffic_url(url);
        let (host, path) = split_host_path(&url);
        let mut entry = StoredEntry {
            summary: TrafficSummary {
                id,
                key: if stored { format!("replay-{id}") } else { "replay-unstored".to_string() },
                time: now_unix_ms(),
                method: method.to_string(),
                url,
                host,
                path,
                status: Some(status),
                status_text: Some(status_text),
                mime,
                size: 0,
                body_bytes: response_body_bytes,
                wire_bytes: response_body_bytes,
                duration_ms: Some(duration_ms),
                ttfb_ms: None,
                resource_type: Some("Other".to_string()),
                state: TrafficState::Complete,
                session_id,
                project_id,
                instance_key,
                source: "repeater".to_string(),
                owner,
                tab_id: None,
            },
            request: Some(request_body),
            response: Some(response_body),
            encoded_data_length: None,
            request_body_bytes: None,
            response_body_bytes: Some(response_body_bytes),
            error: None,
            frames: Vec::new(),
            frames_truncated: false,
            replayed_from,
            ws_total_bytes: 0,
        };
        entry.refresh_size();
        // Bodies were already capped by the caller (`build_body_for_limit`) and redacted above.
        let summary = entry.summary.clone();
        if stored {
            guard.by_key.insert(entry.summary.key.clone(), id);
            guard.insert_entry_ordered(id, entry);
            if let Some(idx) = guard.entries.iter().position(|(eid, _)| *eid == id) {
                Self::persist_entry_locked(&mut guard, &self.persist_path, idx);
            }
        }
        drop(guard);
        if stored {
            let _ = self.events.send(TrafficStreamEvent {
                event_type: "traffic".to_string(),
                action: "new".to_string(),
                entry: Some(summary.clone()),
            });
        }
        summary
    }

    /// Record one complete exchange described by [`NewTrafficExchange`] (used by agent
    /// traffic: `web_fetch`, the bash/skill local capture proxy, or any future recorder).
    ///
    /// Honors `enabled` / `max_entries`; applies `max_body_bytes` / `script_max_body_bytes`,
    /// allocates ids and sequences through the store ring buffer, appends the JSONL snapshot,
    /// and broadcasts an SSE `new` (or `update` when an explicit `key` matches an existing
    /// entry). Returns `None` when disabled, when `max_entries == 0`, for inline `data:` /
    /// `blob:` URLs, or when the auto-id range is exhausted.
    pub fn record_exchange(&self, exchange: NewTrafficExchange) -> Option<TrafficSummary> {
        if !self.config.enabled || self.config.max_entries == 0 {
            return None;
        }
        let raw_url = exchange.url.trim();
        if raw_url.is_empty() || is_inline_data_url(raw_url) {
            return None;
        }
        let url = redact_traffic_url(raw_url);
        if url.is_empty() {
            return None;
        }
        let max_entries = self.config.max_entries;
        let tcfg = self.config;
        let source = {
            let s = exchange.source.trim();
            if s.is_empty() { AGENT_TRAFFIC_SOURCE.to_string() } else { s.to_string() }
        };
        let mime = exchange.mime.clone().or_else(|| {
            exchange
                .response
                .as_ref()
                .and_then(|r| header_value_ci(&r.headers, "content-type"))
                .map(|ct| ct.split(';').next().unwrap_or(ct).trim().to_ascii_lowercase())
                .filter(|m| !m.is_empty())
        });
        let script = is_script_resource(exchange.resource_type.as_deref(), mime.as_deref());
        let secrets = redaction_secrets();
        // Full decoded lengths must be derived before capture truncation.
        let request_body_bytes = exchange.request_body_bytes.or_else(|| {
            exchange.request.as_ref().and_then(|r| r.body.as_ref().map(|_| decoded_body_len(r)))
        });
        let response_body_bytes = exchange.response_body_bytes.or_else(|| {
            exchange.response.as_ref().and_then(|r| r.body.as_ref().map(|_| decoded_body_len(r)))
        });
        let request = exchange.request.map(|mut b| {
            b.headers = sanitize_captured_headers(b.headers);
            redact_traffic_body(&mut b, &secrets);
            cap_captured_body(b, tcfg.max_body_bytes)
        });
        let response = exchange.response.map(|mut b| {
            let limit = if script { tcfg.script_max_body_bytes } else { tcfg.max_body_bytes };
            b.headers = sanitize_captured_headers(b.headers);
            redact_traffic_body(&mut b, &secrets);
            cap_captured_body(b, limit)
        });
        let mut frames: Vec<WsFrame> = exchange
            .frames
            .into_iter()
            .map(|mut f| {
                f.data = redact_ws_payload(&f.data, f.opcode, &secrets);
                if truncate_ws_frame_data(&mut f.data) {
                    f.truncated = true;
                }
                f
            })
            .collect();
        let mut frames_truncated = false;
        enforce_ws_frame_limits(&mut frames, &mut frames_truncated);
        let (host, path) = split_host_path(&url);
        let trim_opt = |v: Option<String>| {
            v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        };
        let owner = trim_opt(exchange.owner);
        let session_id = trim_opt(exchange.session_id);
        let project_id = trim_opt(exchange.project_id);
        let instance_key = trim_opt(exchange.instance_key);
        let tab_id = trim_opt(exchange.tab_id);
        let explicit_key = trim_opt(exchange.key);
        let time = exchange.time.unwrap_or_else(now_unix_ms);

        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // Only treat `explicit_key` as an update when the mapped entry still lives in memory;
        // otherwise an evicted id would be re-inserted at the tail (breaking id ordering) or
        // collide with a newer entry.
        let existing_id = explicit_key.as_deref().and_then(|k| {
            guard
                .by_key
                .get(k)
                .copied()
                .filter(|id| guard.entries.iter().any(|(eid, _)| eid == id))
        });
        if let Some(k) = explicit_key.as_deref()
            && existing_id.is_none()
            && guard.by_key.contains_key(k)
        {
            guard.by_key.remove(k);
        }
        let (id, key, is_new) = match existing_id {
            Some(id) => {
                let key = guard
                    .entries
                    .iter()
                    .find(|(eid, _)| *eid == id)
                    .map(|(_, e)| e.summary.key.clone())
                    .or_else(|| explicit_key.clone())
                    .unwrap_or_else(|| format!("{source}-{id}"));
                (id, key, false)
            }
            None => {
                let id = allocate_id(&mut guard)?;
                let key = match explicit_key {
                    Some(k) => k,
                    None => {
                        let base = format!("{source}-{id}");
                        let mut candidate = base.clone();
                        let mut suffix = 1u32;
                        while guard.by_key.contains_key(&candidate) {
                            suffix += 1;
                            candidate = format!("{base}-{suffix}");
                        }
                        candidate
                    }
                };
                guard.evict_for_capacity(max_entries);
                guard.by_key.insert(key.clone(), id);
                (id, key, true)
            }
        };

        let mut entry = StoredEntry {
            summary: TrafficSummary {
                id,
                key,
                time,
                method: {
                    let m = exchange.method.trim();
                    if m.is_empty() { "GET".to_string() } else { m.to_string() }
                },
                url,
                host,
                path,
                status: exchange.status,
                status_text: exchange.status_text,
                mime,
                size: 0,
                body_bytes: 0,
                wire_bytes: 0,
                duration_ms: exchange.duration_ms,
                ttfb_ms: exchange.ttfb_ms,
                resource_type: exchange.resource_type,
                state: exchange.state,
                session_id,
                project_id,
                instance_key,
                source,
                owner,
                tab_id,
            },
            request,
            response,
            encoded_data_length: exchange.wire_bytes,
            request_body_bytes,
            response_body_bytes,
            error: exchange.error,
            frames,
            frames_truncated,
            replayed_from: exchange.replayed_from,
            ws_total_bytes: 0,
        };
        entry.refresh_size();
        let summary = entry.summary.clone();
        let idx = match guard.entries.iter().position(|(eid, _)| *eid == id) {
            Some(idx) => {
                guard.entries[idx].1 = entry;
                idx
            }
            None => {
                guard.insert_entry_ordered(id, entry);
                guard.entries.iter().position(|(eid, _)| *eid == id).unwrap_or(0)
            }
        };
        Self::persist_entry_locked(&mut guard, &self.persist_path, idx);
        drop(guard);
        let _ = self.events.send(TrafficStreamEvent {
            event_type: "traffic".to_string(),
            action: if is_new { "new" } else { "update" }.to_string(),
            entry: Some(summary.clone()),
        });
        Some(summary)
    }

    /// Remove all entries and publish a `clear` event (`next_id` stays monotonic in memory and
    /// is persisted as a metadata line so cleared ids are never reused after a restart).
    pub fn clear(&self) {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.entries.clear();
            guard.by_key.clear();
            guard.file = None;
            guard.next_id = normalize_next_id(guard.next_id);
            if let Some(path) = &self.persist_path {
                let content = format!("{}\n", jsonl_meta_line(guard.next_id));
                if let Err(err) = write_jsonl_atomic(path, &content) {
                    tracing::warn!(
                        path = %path.display(),
                        %err,
                        "failed to reset traffic JSONL; keeping existing file"
                    );
                }
                guard.file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .ok();
                guard.appends_since_rewrite = 0;
                guard.persist_bytes = content.len() as u64;
                guard.appended_bytes = 0;
            }
        }
        let _ = self.events.send(TrafficStreamEvent {
            event_type: "traffic".to_string(),
            action: "clear".to_string(),
            entry: None,
        });
    }

    /// Query matching summaries sorted by `id` descending (newest first), capped at
    /// `filter.limit` (HTTP handler enforces its own 2000 limit cap). Only summary fields are
    /// cloned; request/response bodies and WS frames stay untouched in the store.
    pub fn query(&self, filter: &TrafficFilter) -> Vec<TrafficSummary> {
        self.query_page(filter).0
    }

    /// Like [`TrafficStore::query`] but also returns the number of matching entries omitted by
    /// `filter.limit` (`skipped`; `has_more = skipped > 0`), for list API pagination metadata.
    pub fn query_page(&self, filter: &TrafficFilter) -> (Vec<TrafficSummary>, usize) {
        let compiled = CompiledTrafficFilter::compile(filter);
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<TrafficSummary> = Vec::new();
        let mut skipped = 0usize;
        for (_, entry) in guard.entries.iter().rev() {
            let s = &entry.summary;
            if is_inline_data_url(&s.url) || !compiled.matches(s) {
                continue;
            }
            if out.len() < filter.limit {
                out.push(s.clone());
            } else {
                skipped += 1;
            }
        }
        (out, skipped)
    }

    /// Most recent `limit` summaries in ascending `id` order (oldest of the window first).
    /// Used by sitemap backfill so page origins are learned in chronological order.
    pub fn summaries(&self, limit: usize) -> Vec<TrafficSummary> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let skip = guard.entries.len().saturating_sub(limit);
        guard
            .entries
            .iter()
            .skip(skip)
            .filter(|(_, e)| !is_inline_data_url(&e.summary.url))
            .map(|(_, e)| e.summary.clone())
            .collect()
    }

    /// Same filtering as `query` but returning full `TrafficDetail` rows (used by HAR export).
    pub fn query_details(&self, filter: &TrafficFilter) -> Vec<TrafficDetail> {
        if filter.limit == 0 {
            return Vec::new();
        }
        let compiled = CompiledTrafficFilter::compile(filter);
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<TrafficDetail> = Vec::new();
        for (_, entry) in guard.entries.iter().rev() {
            let s = &entry.summary;
            if is_inline_data_url(&s.url) || !compiled.matches(s) {
                continue;
            }
            out.push(entry.to_detail());
            if out.len() >= filter.limit {
                break;
            }
        }
        out
    }

    /// Look up full detail by numeric `id`.
    pub fn get(&self, id: u64) -> Option<TrafficDetail> {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .iter()
            .find(|(entry_id, _)| *entry_id == id)
            .map(|(_, entry)| entry.to_detail())
    }

    /// Number of stored entries attributed to `project_id`.
    pub fn count_by_project(&self, project_id: &str) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .entries
            .iter()
            .filter(|(_, e)| e.summary.project_id.as_deref() == Some(project_id))
            .count()
    }

    /// Idempotent startup backfill: assign a project to every entry that has none using
    /// `resolve` (receives the entry's `session_id`). Entries `resolve` leaves `None` stay
    /// unattributed. Rewrites the JSONL snapshot when anything changed. Returns the count.
    pub fn migrate_projects<F>(&self, resolve: F) -> usize
    where
        F: Fn(Option<&str>) -> Option<String>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.entries.iter().all(|(_, e)| e.summary.project_id.is_some()) {
            return 0;
        }
        let mut changed = 0usize;
        let mut new_entries: VecDeque<(u64, StoredEntry)> = VecDeque::with_capacity(guard.entries.len());
        // Drain and rebuild so we can persist the full snapshot after the pass.
        while let Some((id, mut entry)) = guard.entries.pop_front() {
            if entry.summary.project_id.is_none()
                && let Some(project_id) = resolve(entry.summary.session_id.as_deref())
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
            {
                entry.summary.project_id = Some(project_id);
                changed += 1;
            }
            new_entries.push_back((id, entry));
        }
        guard.entries = new_entries;
        if changed == 0 {
            return 0;
        }
        Self::rewrite_snapshot(&mut guard, &self.persist_path);
        changed
    }

    /// Detach every entry of `project_id` from it (`project_id = None`), keeping the entries.
    /// Publishes a reset sequence (`clear` + `update` for every remaining entry) when anything
    /// changed so live clients refresh project badges and drop entries outside their scope.
    /// Returns the number of entries detached.
    pub fn clear_project(&self, project_id: &str) -> usize {
        let (changed, remaining) = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let mut changed = 0usize;
            for (_, entry) in guard.entries.iter_mut() {
                if entry.summary.project_id.as_deref() == Some(project_id) {
                    entry.summary.project_id = None;
                    changed += 1;
                }
            }
            if changed == 0 {
                return 0;
            }
            Self::rewrite_snapshot(&mut guard, &self.persist_path);
            let remaining = Self::visible_summaries(&guard);
            (changed, remaining)
        };
        self.emit_reset_events(remaining);
        changed
    }

    /// Physically delete every entry matching `project_id` and/or `session_id` (both applied
    /// conjunctively when provided). Publishes a reset sequence (`clear` + `update` for every
    /// remaining entry) when anything was removed so live clients refresh their list. Returns
    /// the exact removed count (0 when neither scope is given).
    pub fn remove_matching(&self, project_id: Option<&str>, session_id: Option<&str>) -> usize {
        let project = project_id.map(str::trim).filter(|p| !p.is_empty());
        let session = session_id.map(str::trim).filter(|s| !s.is_empty());
        if project.is_none() && session.is_none() {
            return 0;
        }
        let (removed, remaining) = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let removed_keys: Vec<String> = guard
                .entries
                .iter()
                .filter(|(_, e)| {
                    project.is_none_or(|p| e.summary.project_id.as_deref() == Some(p))
                        && session.is_none_or(|s| e.summary.session_id.as_deref() == Some(s))
                })
                .map(|(_, e)| e.summary.key.clone())
                .collect();
            if removed_keys.is_empty() {
                return 0;
            }
            let removed_set: HashSet<&str> = removed_keys.iter().map(String::as_str).collect();
            let removed = removed_keys.len();
            guard
                .entries
                .retain(|(_, e)| !removed_set.contains(e.summary.key.as_str()));
            for key in &removed_keys {
                guard.by_key.remove(key);
            }
            Self::rewrite_snapshot(&mut guard, &self.persist_path);
            let remaining = Self::visible_summaries(&guard);
            (removed, remaining)
        };
        self.emit_reset_events(remaining);
        removed
    }

    /// Physically delete every entry of `project_id` (`purge=true`). Publishes a reset sequence
    /// (`clear` + `update` for every remaining entry) when anything was removed so live clients
    /// drop purged entries without losing other projects. Returns the exact removed count.
    pub fn remove_by_project(&self, project_id: &str) -> usize {
        self.remove_matching(Some(project_id), None)
    }

    fn visible_summaries(guard: &StoreInner) -> Vec<TrafficSummary> {
        guard
            .entries
            .iter()
            .filter(|(_, e)| !is_inline_data_url(&e.summary.url))
            .map(|(_, e)| e.summary.clone())
            .collect()
    }

    /// Publish a `clear` event followed by `update` events for every remaining entry: clients
    /// replace their list with exactly `remaining` without needing a new stream action type.
    fn emit_reset_events(&self, remaining: Vec<TrafficSummary>) {
        let _ = self.events.send(TrafficStreamEvent {
            event_type: "traffic".to_string(),
            action: "clear".to_string(),
            entry: None,
        });
        for entry in remaining {
            let _ = self.events.send(TrafficStreamEvent {
                event_type: "traffic".to_string(),
                action: "update".to_string(),
                entry: Some(entry),
            });
        }
    }

    /// Rewrite the whole JSONL snapshot from the current in-memory entries atomically (temp
    /// file + fsync + rename; the previous file is kept on failure) and reopens the append
    /// handle afterwards.
    fn rewrite_snapshot(guard: &mut StoreInner, path: &Option<PathBuf>) {
        guard.file = None;
        guard.next_id = normalize_next_id(guard.next_id);
        let Some(path) = path else { return };
        let mut content = String::new();
        for (_, entry) in &guard.entries {
            if let Some(json) = serialize_entry_for_persist(entry) {
                content.push_str(&json);
                content.push('\n');
            }
        }
        content.push_str(&jsonl_meta_line(guard.next_id));
        content.push('\n');
        if let Err(err) = write_jsonl_atomic(path, &content) {
            tracing::warn!(
                path = %path.display(),
                %err,
                "failed to rewrite traffic JSONL; keeping existing file"
            );
        }
        guard.file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok();
        guard.appends_since_rewrite = 0;
        guard.persist_bytes = content.len() as u64;
        guard.appended_bytes = 0;
    }
}

/// True for `data:` / `blob:` inline resource URLs — browser-internal pseudo requests that
/// are not real network traffic and must stay out of the traffic panel/store.
pub fn is_inline_data_url(url: &str) -> bool {
    let t = url.trim_start();
    let prefix: String = t.chars().take(5).collect::<String>().to_ascii_lowercase();
    prefix == "data:" || prefix == "blob:"
}

fn owner_tab_from_params(params: &Value) -> (Option<String>, Option<String>) {
    let tab_id = params
        .get("tab_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let owner = params
        .get("owner")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (owner, tab_id)
}

fn apply_owner_tab_tags(entry: &mut StoredEntry, owner: Option<&str>, tab_id: Option<&str>) {
    if let Some(o) = owner {
        entry.summary.owner = Some(o.to_string());
    }
    if let Some(t) = tab_id {
        entry.summary.tab_id = Some(t.to_string());
    }
}

fn apply_tags(entry: &mut StoredEntry, session_id: Option<&str>, instance_key: Option<&str>) {
    if let Some(s) = session_id {
        entry.summary.session_id = Some(s.to_string());
    }
    if let Some(k) = instance_key {
        entry.summary.instance_key = Some(k.to_string());
    }
}

fn apply_project_tag(entry: &mut StoredEntry, project_id: Option<&str>) {
    if let Some(p) = project_id.map(str::trim).filter(|p| !p.is_empty()) {
        entry.summary.project_id = Some(p.to_string());
    }
}

fn apply_phase(entry: &mut StoredEntry, phase: &str, params: &Value, cfg: &TrafficConfig) {
    let max_body = cfg.max_body_bytes;
    match phase {
        "request" => {
            if let Some(req) = params.get("request").and_then(Value::as_object) {
                let method = req
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .unwrap_or("GET");
                let raw_url = req.get("url").and_then(Value::as_str).unwrap_or("");
                let url = redact_traffic_url(raw_url);
                let (host, path) = split_host_path(&url);
                entry.summary.method = method.to_string();
                entry.summary.url = url;
                entry.summary.host = host;
                entry.summary.path = path;
                if let Some(ts) = json_u64(req.get("timestamp_ms")) {
                    entry.summary.time = ts;
                }
                entry.request_body_bytes = json_u64(req.get("body_bytes"));
                entry.request = Some(build_body(
                    req.get("headers"),
                    req.get("body"),
                    req.get("body_encoding"),
                    req.get("body_truncated").and_then(Value::as_bool).unwrap_or(false),
                    req.get("body_unavailable").and_then(Value::as_bool).unwrap_or(false),
                    req.get("body_partial").and_then(Value::as_bool).unwrap_or(false),
                    max_body,
                ));
            }
            entry.summary.state = TrafficState::Pending;
            entry.response = None;
            entry.error = None;
            entry.encoded_data_length = None;
            entry.response_body_bytes = None;
            entry.summary.status = None;
            entry.summary.status_text = None;
            entry.summary.duration_ms = None;
            entry.summary.ttfb_ms = None;
            entry.refresh_size();
        }
        "response" => {
            if let Some(res) = params.get("response").and_then(Value::as_object) {
                entry.summary.status = res
                    .get("status")
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok());
                entry.summary.status_text =
                    res.get("status_text").and_then(Value::as_str).map(str::to_string);
                entry.summary.mime = res.get("mime").and_then(Value::as_str).map(str::to_string);
                entry.summary.resource_type =
                    res.get("resource_type").and_then(Value::as_str).map(str::to_string);
                entry.encoded_data_length = json_u64(res.get("encoded_data_length"));
                entry.response_body_bytes = json_u64(res.get("body_bytes"));
                if let Some(timing) = res.get("timing").and_then(Value::as_object) {
                    entry.summary.duration_ms =
                        timing.get("duration_ms").and_then(Value::as_f64);
                    entry.summary.ttfb_ms = timing.get("ttfb_ms").and_then(Value::as_f64);
                    if entry.summary.time == 0
                        && let Some(started) = json_u64(timing.get("started_at_ms"))
                    {
                        entry.summary.time = started;
                    }
                }
                let resp_limit = if is_script_resource(
                    entry.summary.resource_type.as_deref(),
                    entry.summary.mime.as_deref(),
                ) {
                    cfg.script_max_body_bytes
                } else {
                    cfg.max_body_bytes
                };
                entry.response = Some(build_body(
                    res.get("headers"),
                    res.get("body"),
                    res.get("body_encoding"),
                    res.get("body_truncated").and_then(Value::as_bool).unwrap_or(false),
                    false,
                    false,
                    resp_limit,
                ));
                entry.error = None;
            }
            entry.summary.state = TrafficState::Complete;
            entry.refresh_size();
        }
        "failed" => {
            entry.summary.state = TrafficState::Failed;
            entry.error = Some(
                params
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("request failed")
                    .to_string(),
            );
        }
        _ => {}
    }
}

/// Build a `TrafficBody` applying `max_body` truncation (public for replay engine reuse).
pub fn build_body_for_limit(
    headers: BTreeMap<String, String>,
    body: Option<String>,
    encoding: BodyEncoding,
    incoming_truncated: bool,
    body_unavailable: bool,
    body_partial: bool,
    max_body: usize,
) -> TrafficBody {
    let secrets = redaction_secrets();
    let (body_str, cut) = match body {
        Some(mut text) => {
            // Redact before truncation so a secret is scrubbed even when it straddles the cap.
            redact_body_string(&mut text, encoding, &secrets);
            let (s, cut) = truncate_body(&text, max_body, encoding);
            (Some(s), cut)
        }
        None => (None, false),
    };
    TrafficBody {
        headers,
        body: body_str,
        body_encoding: encoding,
        body_truncated: incoming_truncated || cut,
        body_unavailable,
        body_partial,
    }
}

fn build_body(
    headers: Option<&Value>,
    body: Option<&Value>,
    encoding: Option<&Value>,
    incoming_truncated: bool,
    body_unavailable: bool,
    body_partial: bool,
    max_body: usize,
) -> TrafficBody {
    let mut header_map = BTreeMap::new();
    if let Some(obj) = headers.and_then(Value::as_object) {
        let pairs = obj.iter().filter_map(|(k, v)| match v {
            Value::Null => None,
            Value::String(s) => Some((k.clone(), s.clone())),
            other => Some((k.clone(), other.to_string())),
        });
        header_map = sanitize_captured_headers(pairs);
    }
    let enc = BodyEncoding::parse(encoding);
    let raw_body = body.and_then(Value::as_str);
    build_body_for_limit(
        header_map,
        raw_body.map(str::to_string),
        enc,
        incoming_truncated,
        body_unavailable,
        body_partial,
        max_body,
    )
}

/// Truncate `text` to at most `max_bytes` bytes, respecting UTF-8 boundaries for text and
/// 4-character base64 quanta for base64. Returns `(slice, was_truncated)`.
pub fn truncate_body(text: &str, max_bytes: usize, encoding: BodyEncoding) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    if encoding == BodyEncoding::Base64 {
        end -= end % 4;
    }
    (text[..end].to_string(), true)
}

fn json_u64(value: Option<&Value>) -> Option<u64> {
    let v = value?;
    v.as_u64().or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Manually split `scheme://host[:port]/path?query` into `(host[:port], /path?query)` without
/// extra dependencies.
/// Whether `mime` looks like JavaScript (`javascript` or `ecmascript`, case-insensitive).
pub fn is_script_mime(mime: Option<&str>) -> bool {
    mime.map(|m| {
        let l = m.to_ascii_lowercase();
        l.contains("javascript") || l.contains("ecmascript")
    })
    .unwrap_or(false)
}

/// Whether `mime` looks like a textual payload (HTML/JSON/XML/JS/form/svg/text).
pub fn is_textual_mime(mime: Option<&str>) -> bool {
    let Some(m) = mime.map(|s| s.to_ascii_lowercase()) else { return false };
    m.contains("text/")
        || m.contains("json")
        || m.contains("xml")
        || m.contains("javascript")
        || m.contains("ecmascript")
        || m.contains("x-www-form-urlencoded")
        || m.contains("svg")
        || m.contains("graphql")
        || m.contains("html")
}

/// Whether a response is a Script resource by CDP `resource_type` or MIME.
pub fn is_script_resource(resource_type: Option<&str>, mime: Option<&str>) -> bool {
    resource_type.is_some_and(|r| r.eq_ignore_ascii_case("Script")) || is_script_mime(mime)
}

pub fn split_host_path(url: &str) -> (String, String) {
    let rest = match url.find("://") {
        Some(idx) => &url[idx + 3..],
        None => url.strip_prefix("//").unwrap_or(url),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = match authority.rfind('@') {
        Some(at) => authority[at + 1..].to_string(),
        None => authority.to_string(),
    };
    let tail = &rest[authority_end..];
    let tail_no_frag = tail.split('#').next().unwrap_or("");
    let path = if tail_no_frag.is_empty() {
        "/".to_string()
    } else if let Some(stripped) = tail_no_frag.strip_prefix('?') {
        format!("/?{stripped}")
    } else if tail_no_frag.starts_with('/') {
        tail_no_frag.to_string()
    } else {
        format!("/{tail_no_frag}")
    };
    (host, path)
}

// ---------------------------------------------------------------------------
// Minimal base64 (RFC 4648 standard alphabet with `=` padding) — avoids a new crate dep.
// ---------------------------------------------------------------------------

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() >= 2 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() == 3 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a') as u32 + 26),
        b'0'..=b'9' => Some((b - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (idx, chunk) in clean.chunks(4).enumerate() {
        let last_chunk = idx + 1 == clean.len() / 4;
        let c0 = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_string())?;
        let c1 = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_string())?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if pad2 && !pad3 {
            return Err("invalid base64 padding".to_string());
        }
        if (pad2 || pad3) && !last_chunk {
            return Err("base64 padding only allowed in last group".to_string());
        }
        let c2 = if pad2 { 0 } else { b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_string())? };
        let c3 = if pad3 { 0 } else { b64_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_string())? };
        let n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(key: &str, method: &str, url: &str, ts: u64) -> Value {
        json!({
            "key": key,
            "phase": "request",
            "request": {
                "method": method,
                "url": url,
                "headers": {"Host": "example.com", "Content-Length": 3},
                "body": null,
                "body_encoding": "text",
                "timestamp_ms": ts
            }
        })
    }

    fn res(key: &str, status: u16, body: &str) -> Value {
        json!({
            "key": key,
            "phase": "response",
            "response": {
                "status": status,
                "status_text": if status == 200 { "OK" } else { "Not Found" },
                "headers": {"Content-Type": "text/html"},
                "mime": "text/html",
                "body": body,
                "body_encoding": "text",
                "body_truncated": false,
                "encoded_data_length": 1234,
                "resource_type": "Document",
                "timing": {"ttfb_ms": 12.3, "duration_ms": 45.6, "started_at_ms": 1797000000000u64}
            }
        })
    }

    #[test]
    fn inline_data_and_blob_requests_are_ignored() {        assert!(is_inline_data_url("data:image/png;base64,AAAA"));
        assert!(is_inline_data_url("  DATA:text/plain,hi"));
        assert!(is_inline_data_url("blob:https://x.test/abc"));
        assert!(!is_inline_data_url("https://x.test/data:foo"));
        assert!(!is_inline_data_url("http://example.com/"));

        let store = TrafficStore::new(TrafficConfig::default());
        assert!(!store.handle_notification(&req("d1", "GET", "data:image/png;base64,iVBORw0KGgo=", 1)));
        assert!(!store.handle_notification(&req("b1", "GET", "blob:https://i.gdcmxy.edu.cn/uuid", 2)));
        assert_eq!(store.len(), 0);
        assert!(store.query(&TrafficFilter::default()).is_empty());
        assert!(store.summaries(100).is_empty());

        // Normal requests still stored.
        assert!(store.handle_notification(&req("n1", "GET", "https://i.gdcmxy.edu.cn/app.js", 3)));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn merges_phases_and_assigns_monotonic_ids() {
        let store = TrafficStore::new(TrafficConfig::default());
        let mut rx = store.subscribe();
        assert!(store.handle_notification(&req("k1", "GET", "http://example.com/a?x=1#frag", 1_797_000_000_000)));
        assert!(store.handle_notification(&req("k2", "POST", "https://sub.test:8443/login", 1_797_000_000_010)));
        assert_eq!(store.len(), 2);

        let list = store.query(&TrafficFilter::default());
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, 2);
        assert_eq!(list[1].id, 1);
        assert_eq!(list[1].state, TrafficState::Pending);
        assert_eq!(list[1].host, "example.com");
        assert_eq!(list[1].path, "/a?x=1");
        assert_eq!(list[1].time, 1_797_000_000_000);
        assert_eq!(list[0].host, "sub.test:8443");
        assert_eq!(list[0].path, "/login");
        assert_eq!(list[1].source, "browser");
        assert_eq!(list[1].session_id, None);
        assert_eq!(list[1].instance_key, None);

        assert!(store.handle_notification(&res("k1", 200, "<html>hi</html>")));
        assert_eq!(store.len(), 2);
        let d = store.get(1).unwrap();
        assert_eq!(d.summary.id, 1);
        assert_eq!(d.summary.state, TrafficState::Complete);
        assert_eq!(d.summary.status, Some(200));
        assert_eq!(d.summary.status_text.as_deref(), Some("OK"));
        assert_eq!(d.summary.size, 1234);
        assert_eq!(d.summary.body_bytes, 15);
        assert_eq!(d.summary.wire_bytes, 1234);
        assert_eq!(d.summary.duration_ms, Some(45.6));
        assert_eq!(d.summary.ttfb_ms, Some(12.3));
        assert_eq!(d.summary.mime.as_deref(), Some("text/html"));
        assert_eq!(d.summary.resource_type.as_deref(), Some("Document"));
        assert_eq!(d.request.as_ref().unwrap().headers.get("Content-Length").map(String::as_str), Some("3"));
        assert_eq!(d.response.as_ref().unwrap().body.as_deref(), Some("<html>hi</html>"));
        assert!(d.error.is_none());
        assert!(d.frames.is_empty());
        assert_eq!(d.replayed_from, None);
        let j = serde_json::to_value(&d).unwrap();
        assert_eq!(j["id"], 1);
        assert_eq!(j["state"], "complete");
        assert_eq!(j["request"]["body_encoding"], "text");
        assert_eq!(j["response"]["body_truncated"], false);
        assert_eq!(j["error"], Value::Null);
        assert_eq!(j["source"], "browser");
        assert_eq!(j["session_id"], Value::Null);
        assert_eq!(j["instance_key"], Value::Null);
        assert_eq!(j["frames"], json!([]));
        assert_eq!(j["replayed_from"], Value::Null);

        assert!(store.handle_notification(&json!({"key":"k2","phase":"failed","error":"net::ERR_CONNECTION_REFUSED"})));
        let d2 = store.get(2).unwrap();
        assert_eq!(d2.summary.state, TrafficState::Failed);
        assert_eq!(d2.error.as_deref(), Some("net::ERR_CONNECTION_REFUSED"));
        assert_eq!(d2.summary.status, None);

        let e1 = rx.try_recv().unwrap();
        assert_eq!(e1.action, "new");
        assert_eq!(e1.event_type, "traffic");
        assert_eq!(rx.try_recv().unwrap().action, "new");
        assert_eq!(rx.try_recv().unwrap().action, "update");
        assert_eq!(rx.try_recv().unwrap().action, "update");
    }

    #[test]
    fn ring_eviction_and_clear() {
        let store = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 3, max_body_bytes: 1024, ..TrafficConfig::default() });
        for i in 0..5u32 {
            store.handle_notification(&req(&format!("k{i}"), "GET", &format!("http://h/{i}"), 100 + i as u64));
        }
        assert_eq!(store.len(), 3);
        let ids: Vec<u64> = store.query(&TrafficFilter::default()).into_iter().map(|s| s.id).collect();
        assert_eq!(ids, vec![5, 4, 3]);
        assert!(store.get(1).is_none() && store.get(2).is_none());
        store.handle_notification(&res("k0", 200, "x"));
        assert_eq!(store.len(), 3);
        assert!(store.query(&TrafficFilter::default()).iter().any(|s| s.id == 6 && s.key == "k0"));

        store.clear();
        assert_eq!(store.len(), 0);
        assert!(store.query(&TrafficFilter::default()).is_empty());
        store.handle_notification(&req("after", "GET", "http://h/after", 999));
        assert_eq!(store.query(&TrafficFilter::default())[0].id, 7);
    }

    #[test]
    fn body_truncation_respects_utf8_and_base64_and_sidecar_flag() {
        let store = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 10, max_body_bytes: 10, ..TrafficConfig::default() });
        let long_text = "你好世界啊";
        store.handle_notification(&json!({
            "key": "u1", "phase": "response",
            "response": {"status": 200, "body": long_text, "body_encoding": "text", "body_truncated": false, "encoded_data_length": 15}
        }));
        let d = store.get(1).unwrap();
        let r = d.response.unwrap();
        assert_eq!(r.body.as_deref(), Some("你好世"));
        assert!(r.body_truncated);
        assert_eq!(d.summary.size, 15);

        let b64 = "QUJDREVGR0hJSktMTU5P";
        let (s, cut) = truncate_body(b64, 10, BodyEncoding::Base64);
        assert!(cut);
        assert_eq!(s, "QUJDREVG");
        assert_eq!(s.len(), 8);
        assert_eq!(s.len() % 4, 0);

        store.handle_notification(&json!({
            "key": "u2", "phase": "response",
            "response": {"status": 200, "body": "short", "body_encoding": "text", "body_truncated": true}
        }));
        assert!(store.get(2).unwrap().response.unwrap().body_truncated);
    }

    #[test]
    fn filters_since_limit_method_status_host_q_session_and_sort() {
        let store = TrafficStore::new(TrafficConfig::default());
        let urls = [
            ("GET", "http://alpha.example.com/a", 200, Some("s1")),
            ("POST", "http://beta.example.com/api/Items", 201, Some("s2")),
            ("get", "https://alpha.example.com/b?q=Needle", 404, Some("s1")),
            ("PUT", "http://gamma.test/needle", 500, None),
        ];
        for (i, (m, u, st, sid)) in urls.iter().enumerate() {
            store.handle_notification_tagged(&req(&format!("k{i}"), m, u, 1000 + i as u64), *sid, Some(&format!("inst-{i}")));
            store.handle_notification(&res(&format!("k{i}"), *st, "ok"));
        }

        let all = store.query(&TrafficFilter::default());
        assert_eq!(all.iter().map(|e| e.id).collect::<Vec<_>>(), vec![4, 3, 2, 1]);

        let since = store.query(&TrafficFilter { since: Some(2), ..TrafficFilter::default() });
        assert_eq!(since.iter().map(|e| e.id).collect::<Vec<_>>(), vec![4, 3]);

        let lim = store.query(&TrafficFilter { limit: 2, ..TrafficFilter::default() });
        assert_eq!(lim.iter().map(|e| e.id).collect::<Vec<_>>(), vec![4, 3]);

        let m = store.query(&TrafficFilter { method: Some("GET".into()), ..TrafficFilter::default() });
        assert_eq!(m.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 1]);

        let st = store.query(&TrafficFilter { status: Some(404), ..TrafficFilter::default() });
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].id, 3);

        let h = store.query(&TrafficFilter { host: Some("ALPHA.".into()), ..TrafficFilter::default() });
        assert_eq!(h.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 1]);

        let q = store.query(&TrafficFilter { q: Some("needle".into()), ..TrafficFilter::default() });
        assert_eq!(q.iter().map(|e| e.id).collect::<Vec<_>>(), vec![4, 3]);

        let combo = store.query(&TrafficFilter {
            method: Some("get".into()),
            host: Some("alpha".into()),
            status: Some(404),
            ..TrafficFilter::default()
        });
        assert_eq!(combo.len(), 1);
        assert_eq!(combo[0].id, 3);

        // session_id filter exact match; tagged session survives untagged response updates.
        let s1 = store.query(&TrafficFilter { session_id: Some("s1".into()), ..TrafficFilter::default() });
        assert_eq!(s1.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3, 1]);
        assert!(s1.iter().all(|e| e.session_id.as_deref() == Some("s1") && e.instance_key.is_some()));
        let s2 = store.query(&TrafficFilter { session_id: Some("S1".into()), ..TrafficFilter::default() });
        assert!(s2.is_empty(), "session_id exact match is case-sensitive");
    }

    #[test]
    fn disabled_store_ignores_notifications_and_url_helpers() {
        let store = TrafficStore::new(TrafficConfig { enabled: false, max_entries: 10, max_body_bytes: 100, ..TrafficConfig::default() });
        assert!(!store.handle_notification(&req("x", "GET", "http://h/", 1)));
        assert!(store.is_empty());

        assert_eq!(split_host_path("http://user:pw@example.com:8080"), ("example.com:8080".into(), "/".into()));
        assert_eq!(split_host_path("https://example.com?q=1"), ("example.com".into(), "/?q=1".into()));
        assert_eq!(split_host_path("https://example.com/a/b?c=d#top"), ("example.com".into(), "/a/b?c=d".into()));
        assert_eq!(split_host_path("wss://ws.test/socket"), ("ws.test".into(), "/socket".into()));
    }

    #[test]
    fn traffic_url_redaction_strips_userinfo_and_masks_sensitive_query_keys() {
        assert_eq!(
            redact_traffic_url("https://user:pass@example.com:8443/api/v1?token=SECRET&page=2&api_key=k&signature=s#frag"),
            "https://example.com:8443/api/v1?token=***&page=2&api_key=***&signature=***#frag"
        );
        assert_eq!(
            redact_traffic_url("wss://alice:sec@ws.test/socket?access_token=abc&room=42"),
            "wss://ws.test/socket?access_token=***&room=42"
        );
        assert_eq!(
            redact_traffic_url("http://example.com/path?q=Needle&x=1"),
            "http://example.com/path?q=Needle&x=1"
        );
        assert_eq!(
            redact_traffic_url("http://h/a?api-key=1&access%5Fkey=2&password=pw&secret_key=sk&session_id=sid"),
            "http://h/a?api-key=***&access%5Fkey=***&password=***&secret_key=***&session_id=***"
        );
        let once = redact_traffic_url("http://u:p@h.test/a?password=pw&next=/x");
        assert_eq!(once, "http://h.test/a?password=***&next=/x");
        assert_eq!(redact_traffic_url(&once), once, "idempotent");
        assert_eq!(redact_traffic_url(""), "");
    }

    #[test]
    fn store_redacts_urls_for_http_ws_replay_exchange_persistence_and_legacy_load() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-url-redact-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            assert!(store.handle_notification(&req(
                "r1",
                "GET",
                "https://user:pa55word@h.test/api?a=1&token=HTTP_SECRET_1&page=2",
                1
            )));
            let d = store.get(1).unwrap();
            assert_eq!(d.summary.url, "https://h.test/api?a=1&token=***&page=2");
            assert_eq!(d.summary.host, "h.test");
            assert_eq!(d.summary.path, "/api?a=1&token=***&page=2");

            assert!(store.handle_ws_notification(
                &json!({
                    "socket_key": "ws1",
                    "url": "wss://u:p@ws.test/socket?access_token=WS_SECRET_2&room=42",
                    "direction": "sent",
                    "opcode": 1,
                    "data": "hello",
                    "timestamp_ms": 10
                }),
                Some("s1"),
                Some("s1"),
            ));
            let w = store.get(2).unwrap();
            assert_eq!(w.summary.url, "wss://ws.test/socket?access_token=***&room=42");
            assert_eq!(w.summary.path, "/socket?access_token=***&room=42");

            let body = |b: &str| {
                build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024)
            };
            let replay = store.record_replay_with_owner(
                "GET",
                "http://u:p@replay.test/r?api_key=REPLAY_SECRET_3&ok=1",
                body(""),
                body("ok"),
                2,
                200,
                "OK".into(),
                None,
                1.0,
                None,
                None,
                None,
                None,
                Some("main".into()),
            );
            assert_eq!(replay.url, "http://replay.test/r?api_key=***&ok=1");

            let ex = store
                .record_exchange(exchange(
                    "http://admin:pw@agent.test/x?token=AGENT_SECRET_4&ok=1",
                    "GET",
                    200,
                ))
                .unwrap();
            assert_eq!(ex.url, "http://agent.test/x?token=***&ok=1");
            assert_eq!(ex.path, "/x?token=***&ok=1");
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        for secret in ["HTTP_SECRET_1", "pa55word", "WS_SECRET_2", "REPLAY_SECRET_3", "AGENT_SECRET_4"] {
            assert!(!raw.contains(secret), "secret {secret} leaked into JSONL: {raw}");
        }

        // Legacy JSONL rows containing raw credentials are redacted when loaded.
        let legacy_path = dir.join("legacy.jsonl");
        let persisted = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let mut legacy = serde_json::to_value(persisted.get(1).unwrap()).unwrap();
        legacy["url"] = json!("https://user:pw@h.test/api?token=LEGACY_SECRET_5&page=2");
        legacy["host"] = json!("h.test");
        legacy["path"] = json!("/api?token=LEGACY_SECRET_5&page=2");
        std::fs::write(&legacy_path, format!("{legacy}\n{}\n", jsonl_meta_line(10))).unwrap();
        let loaded = TrafficStore::new(TrafficConfig::default()).with_persist_path(&legacy_path);
        let d = loaded.get(1).unwrap();
        assert_eq!(d.summary.url, "https://h.test/api?token=***&page=2");
        assert_eq!(d.summary.path, "/api?token=***&page=2");
        assert!(!serde_json::to_string(&d).unwrap().contains("LEGACY_SECRET_5"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn websocket_frames_merge_cap_and_emit_new_update() {
        let store = TrafficStore::new(TrafficConfig::default());
        let mut rx = store.subscribe();
        assert!(store.handle_ws_notification(
            &json!({"socket_key":"sock1","url":"wss://example.com/ws?a=1","direction":"sent","opcode":1,"data":"hello","timestamp_ms":1000}),
            Some("sess-1"),
            Some("sess-1"),
        ));
        assert!(store.handle_ws_notification(
            &json!({"socket_key":"sock1","url":"wss://example.com/ws?a=1","direction":"received","opcode":1,"data":"world!!","timestamp_ms":1005}),
            Some("sess-1"),
            Some("sess-1"),
        ));
        assert_eq!(store.len(), 1);
        assert_eq!(rx.try_recv().unwrap().action, "new");
        assert_eq!(rx.try_recv().unwrap().action, "update");

        let d = store.get(1).unwrap();
        assert_eq!(d.summary.key, "ws:sock1");
        assert_eq!(d.summary.method, "WS");
        assert_eq!(d.summary.resource_type.as_deref(), Some("WebSocket"));
        assert_eq!(d.summary.state, TrafficState::Complete);
        assert!(d.summary.status == Some(101) || d.summary.status.is_none());
        assert_eq!(d.summary.size, 12, "cumulative bytes of frames (5 + 7)");
        assert_eq!(d.summary.body_bytes, 12);
        assert_eq!(d.summary.wire_bytes, 12);
        assert_eq!(d.summary.host, "example.com");
        assert_eq!(d.summary.path, "/ws?a=1");
        assert_eq!(d.frames.len(), 2);
        assert_eq!(d.frames[0].direction, "sent");
        assert_eq!(d.frames[1].direction, "received");
        assert_eq!(d.frames[0].opcode, 1);
        assert!(!d.frames_truncated, "no frames dropped yet");

        // Exactly at the cap (500 total, 2 existing + 498 new): not truncated.
        for i in 0..(MAX_WS_FRAMES_PER_ENTRY as u64 - 2) {
            store.handle_ws_notification(
                &json!({"socket_key":"sock1","url":"wss://example.com/ws?a=1","direction":"received","opcode":2,"data":"abcd","timestamp_ms":2000 + i}),
                Some("sess-1"),
                Some("sess-1"),
            );
        }
        let d_at_cap = store.get(1).unwrap();
        assert_eq!(d_at_cap.frames.len(), MAX_WS_FRAMES_PER_ENTRY);
        assert!(!d_at_cap.frames_truncated, "exactly {MAX_WS_FRAMES_PER_ENTRY} frames is not truncated");
        assert_eq!(d_at_cap.frames[0].time, 1000, "oldest original frame still present");

        // One more frame (501st) drops the oldest and marks the detail as truncated.
        store.handle_ws_notification(
            &json!({"socket_key":"sock1","url":"wss://example.com/ws?a=1","direction":"received","opcode":2,"data":"abcd","timestamp_ms":9000}),
            Some("sess-1"),
            Some("sess-1"),
        );
        let d_over = store.get(1).unwrap();
        assert_eq!(d_over.frames.len(), MAX_WS_FRAMES_PER_ENTRY);
        assert!(d_over.frames_truncated, "501st frame must flag truncation");
        assert_eq!(d_over.frames[0].time, 1005, "oldest frame (ts 1000) was dropped");
        assert_eq!(d_over.frames[MAX_WS_FRAMES_PER_ENTRY - 1].time, 9000);

        // More frames keep the cap and the flag sticky; size keeps accumulating.
        for i in 0..101 {
            store.handle_ws_notification(
                &json!({"socket_key":"sock1","url":"wss://example.com/ws?a=1","direction":"received","opcode":2,"data":"abcd","timestamp_ms":9001 + i}),
                Some("sess-1"),
                Some("sess-1"),
            );
        }
        let d2 = store.get(1).unwrap();
        assert_eq!(d2.frames.len(), MAX_WS_FRAMES_PER_ENTRY);
        assert!(d2.frames_truncated);
        assert_eq!(d2.summary.size, 12 + 600 * 4);
        assert_eq!(d2.summary.body_bytes, 12 + 600 * 4);
        assert_eq!(d2.summary.wire_bytes, 12 + 600 * 4);
    }

    #[test]
    fn websocket_single_frame_and_connection_byte_caps_and_persist_limit() {
        let store = TrafficStore::new(TrafficConfig::default());
        let big = "a".repeat(MAX_WS_FRAME_BYTES + 1024);
        assert!(store.handle_ws_notification(
            &json!({"socket_key":"sockB","url":"wss://b.test/ws","direction":"received","opcode":1,"data":big,"timestamp_ms":1}),
            Some("s1"),
            Some("s1"),
        ));
        let d = store.get(1).unwrap();
        assert_eq!(d.frames[0].data.len(), MAX_WS_FRAME_BYTES);
        assert!(d.frames[0].truncated, "oversized single frame must be marked truncated");
        assert!(!d.frames_truncated, "single-frame cut is not an old-frame drop");
        assert_eq!(d.summary.size, MAX_WS_FRAME_BYTES as u64);

        // A sidecar that already dropped/truncated bytes marks the frame truncated.
        store.handle_ws_notification(
            &json!({"socket_key":"sockB","url":"wss://b.test/ws","direction":"sent","opcode":1,"data":"","bytes_truncated":true,"timestamp_ms":2}),
            Some("s1"),
            Some("s1"),
        );
        assert!(store.get(1).unwrap().frames[1].truncated);

        // Per-connection cumulative byte quota drops the oldest frames and keeps the newest.
        let store2 = TrafficStore::new(TrafficConfig::default());
        let chunk = "x".repeat(250 * 1024);
        let frames_to_exceed = MAX_WS_CONNECTION_BYTES / chunk.len() + 2;
        for i in 0..frames_to_exceed {
            assert!(store2.handle_ws_notification(
                &json!({
                    "socket_key":"sockC",
                    "url":"wss://c.test/ws",
                    "direction":"received",
                    "opcode":1,
                    "data":chunk,
                    "timestamp_ms":100 + i as u64
                }),
                Some("s1"),
                Some("s1"),
            ));
        }
        let d = store2.get(1).unwrap();
        let retained: usize = d.frames.iter().map(|f| f.data.len()).sum();
        assert!(retained <= MAX_WS_CONNECTION_BYTES, "retained {retained} exceeds quota");
        assert!(d.frames.len() < frames_to_exceed);
        assert!(d.frames_truncated, "byte-cap drop must set frames_truncated");
        assert_eq!(d.summary.size as usize, frames_to_exceed * chunk.len(), "size stays cumulative");
        assert_eq!(d.frames.last().unwrap().time, 100 + (frames_to_exceed - 1) as u64);
        assert!(d.frames[0].time > 100, "oldest frames were dropped");
        assert!(d.frames[0].data.len() <= MAX_WS_FRAME_BYTES);

        // Persistence serializer bounds one entry: WS frames are dropped first, then bodies.
        let (trimmed_frames, too_small) = {
            let guard = store.inner.lock().unwrap_or_else(|p| p.into_inner());
            let entry = &guard.entries[0].1;
            (
                serialize_entry_for_persist_with_limit(entry, 4_000),
                serialize_entry_for_persist_with_limit(entry, 10),
            )
        };
        let trimmed_frames = trimmed_frames.expect("frames-dropped snapshot should fit");
        assert!(trimmed_frames.len() <= 4_000);
        let v: Value = serde_json::from_str(&trimmed_frames).unwrap();
        assert_eq!(v["frames"], json!([]));
        assert_eq!(v["frames_truncated"], true);
        assert!(too_small.is_none());

        let store3 = TrafficStore::new(TrafficConfig {
            enabled: true,
            max_entries: 10,
            max_body_bytes: 8_000,
            ..TrafficConfig::default()
        });
        let mut ex = exchange("http://big.test/x", "GET", 200);
        ex.response = Some(TrafficBody {
            headers: BTreeMap::new(),
            body: Some("y".repeat(8_000)),
            body_encoding: BodyEncoding::Text,
            body_truncated: false,
            body_unavailable: false,
            body_partial: false,
        });
        ex.wire_bytes = None;
        let summary = store3.record_exchange(ex).unwrap();
        assert_eq!(summary.id, 1);
        let trimmed_body = {
            let guard = store3.inner.lock().unwrap_or_else(|p| p.into_inner());
            let entry = &guard.entries[0].1;
            serialize_entry_for_persist_with_limit(entry, 4_000).expect("body-dropped snapshot")
        };
        assert!(trimmed_body.len() <= 4_000);
        let v: Value = serde_json::from_str(&trimmed_body).unwrap();
        assert_eq!(v["response"]["body"], Value::Null);
        assert_eq!(v["response"]["body_truncated"], true);
        assert!(serialize_entry_for_persist_with_limit(
            &store3.inner.lock().unwrap_or_else(|p| p.into_inner()).entries[0].1,
            10
        )
        .is_none());
    }

    #[test]
    fn websocket_frames_truncated_flag_persists_and_defaults_false_for_legacy_rows() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-ws-trunc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            for i in 0..=(MAX_WS_FRAMES_PER_ENTRY as u64) {
                assert!(store.handle_ws_notification(
                    &json!({"socket_key":"sockT","url":"wss://t.test/ws","direction":"received","opcode":1,"data":"x","timestamp_ms":1000 + i}),
                    Some("s1"),
                    Some("s1"),
                ));
            }
            let d = store.get(1).unwrap();
            assert_eq!(d.frames.len(), MAX_WS_FRAMES_PER_ENTRY);
            assert!(d.frames_truncated);
        }
        let reopened = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let d = reopened.get(1).unwrap();
        assert_eq!(d.frames.len(), MAX_WS_FRAMES_PER_ENTRY);
        assert!(d.frames_truncated, "truncation flag survives the JSONL roundtrip");

        // Rows persisted before this field existed deserialize as not truncated.
        let mut legacy = serde_json::to_value(&d).unwrap();
        legacy.as_object_mut().unwrap().remove("frames_truncated");
        let legacy: TrafficDetail = serde_json::from_value(legacy).unwrap();
        assert!(!legacy.frames_truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jsonl_persistence_roundtrip_dedup_eviction_and_clear() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-persist-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");

        {
            let store = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 10, max_body_bytes: 100_000, ..TrafficConfig::default() })
                .with_persist_path(&path);
            store.handle_notification_tagged(&req("k1", "GET", "http://a.test/1", 100), Some("s1"), Some("s1"));
            store.handle_notification(&res("k1", 200, "body-one"));
            store.handle_notification_tagged(&req("k2", "GET", "http://a.test/2", 101), Some("s2"), Some("s2"));
            store.handle_notification_tagged(&req("k3", "GET", "http://a.test/3", 102), Some("s3"), Some("s3"));
            store.handle_notification_tagged(&req("k4", "GET", "http://a.test/4", 103), Some("s4"), Some("s4"));
            assert_eq!(store.len(), 4);
            // WS frames persisted too
            store.handle_ws_notification(
                &json!({"socket_key":"wsX","url":"wss://ws.test/x","direction":"received","opcode":1,"data":"ping","timestamp_ms":105}),
                Some("s4"), Some("s4"),
            );
        }

        // Reopen from disk: k1 evicted (max_entries=3); k2, k3, k4 + ws:wsX -> last 3 by id!
        {
            let reopened = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 10, max_body_bytes: 100_000, ..TrafficConfig::default() })
                .with_persist_path(&path);
            let all = reopened.query(&TrafficFilter { limit: 100, ..TrafficFilter::default() });
            // k1 deduped to its final response snapshot + k2 + k3 + k4 + ws:wsX = 5 entries.
            assert_eq!(all.len(), 5, "{all:?}");
            assert!(all.iter().any(|e| e.key == "k2" && e.session_id.as_deref() == Some("s2")));
            let k1 = all.iter().find(|e| e.key == "k1").expect("k1 restored");
            assert_eq!(k1.state, TrafficState::Complete);
            reopened.clear();
        }

        // After clear + reopen -> empty store, and ids stay monotonic (no id reuse): the max id
        // was 5, so `next_id = 6` is persisted via the JSONL metadata line.
        {
            let reopened2 = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            assert_eq!(reopened2.len(), 0);
            reopened2.handle_notification(&req("fresh", "GET", "http://x/", 1));
            assert_eq!(reopened2.query(&TrafficFilter::default())[0].id, 6);
        }

        // Capacity truncation on load: reopen with max_entries=2 keeps newest 2 by id.
        let path2 = dir.join("cap.jsonl");
        {
            let s = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 10, max_body_bytes: 100, ..TrafficConfig::default() })
                .with_persist_path(&path2);
            for i in 1..=5u64 {
                s.handle_notification(&req(&format!("kk{i}"), "GET", "http://c/", i));
            }
        }
        {
            let s2 = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 2, max_body_bytes: 100, ..TrafficConfig::default() })
                .with_persist_path(&path2);
            assert_eq!(s2.len(), 2);
            s2.handle_notification(&req("next", "GET", "http://c/next", 99));
            let ids: Vec<u64> = s2.query(&TrafficFilter::default()).into_iter().map(|s| s.id).collect();
            assert_eq!(ids, vec![6, 5], "next_id restored as max_id + 1 = 6");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn base64_roundtrip_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        for v in [vec![0u8], vec![255, 254, 253, 0, 128], (0..=255u8).collect::<Vec<u8>>()] {
            let enc = base64_encode(&v);
            assert_eq!(base64_decode(&enc).unwrap(), v);
        }
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("@@@@").is_err());
    }

    #[test]
    fn script_responses_use_script_cap_while_documents_use_default_cap() {
        let store = TrafficStore::new(TrafficConfig::default());
        assert_eq!(store.config().script_max_body_bytes, 5 * 1024 * 1024);
        let body_600k = "a".repeat(600 * 1024);

        store.handle_notification(&json!({
            "key": "js1", "phase": "request",
            "request": {"method": "POST", "url": "http://h.test/app.js", "body": body_600k, "body_encoding": "text"}
        }));
        store.handle_notification(&json!({
            "key": "js1", "phase": "response",
            "response": {
                "status": 200, "mime": "application/javascript", "resource_type": "Script",
                "body": body_600k, "body_encoding": "text", "body_truncated": false
            }
        }));
        let d1 = store.get(1).unwrap();
        let r1 = d1.response.unwrap();
        assert_eq!(r1.body.as_deref().map(str::len), Some(600 * 1024));
        assert!(!r1.body_truncated);
        assert_eq!(d1.request.unwrap().body.map(|b| b.len()), Some(262_144));

        store.handle_notification(&json!({
            "key": "js2", "phase": "response",
            "response": {
                "status": 200, "mime": "text/ecmascript", "resource_type": "Other",
                "body": body_600k, "body_encoding": "text"
            }
        }));
        let d2 = store.get(2).unwrap();
        assert_eq!(d2.response.unwrap().body.unwrap().len(), 600 * 1024);

        store.handle_notification(&json!({
            "key": "doc1", "phase": "response",
            "response": {
                "status": 200, "mime": "text/html", "resource_type": "Document",
                "body": body_600k, "body_encoding": "text"
            }
        }));
        let d3 = store.get(3).unwrap();
        let r3 = d3.response.unwrap();
        assert_eq!(r3.body.as_deref().map(str::len), Some(262_144));
        assert!(r3.body_truncated);
    }

    #[test]
    fn size_semantics_body_wire_bytes_and_body_unavailable() {
        let store = TrafficStore::new(TrafficConfig::default());
        let raw = vec![0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let b64 = base64_encode(&raw);

        // Request phase with payload body_bytes (decoded length); wire unknown -> size = body.
        store.handle_notification(&json!({
            "key": "b64req", "phase": "request",
            "request": {
                "method": "POST", "url": "http://x.test/upload",
                "headers": {"Content-Type": "application/octet-stream"},
                "body": b64, "body_encoding": "base64", "body_bytes": raw.len(),
                "body_truncated": false, "body_unavailable": false, "timestamp_ms": 10
            }
        }));
        let s = store.query(&TrafficFilter::default());
        let row = s.iter().find(|e| e.key == "b64req").unwrap();
        assert_eq!(row.body_bytes, raw.len() as u64);
        assert_eq!(row.wire_bytes, raw.len() as u64, "unknown wire length falls back to body_bytes");
        assert_eq!(row.size, raw.len() as u64);
        let detail = store.get(row.id).unwrap();
        let req = detail.request.unwrap();
        assert!(!req.body_unavailable);
        assert_eq!(decoded_body_len(&req), raw.len() as u64);

        // Request without payload body_bytes derives decoded base64 length from stored body.
        store.handle_notification(&json!({
            "key": "b64derive", "phase": "request",
            "request": {
                "method": "POST", "url": "http://x.test/derive", "headers": {},
                "body": b64, "body_encoding": "base64", "timestamp_ms": 11
            }
        }));
        let row = store
            .query(&TrafficFilter::default())
            .into_iter()
            .find(|e| e.key == "b64derive")
            .unwrap();
        assert_eq!(row.body_bytes, raw.len() as u64);
        assert_eq!(row.wire_bytes, raw.len() as u64);
        assert_eq!(row.size, raw.len() as u64);

        // Response phase: body_bytes from payload, wire_bytes from encoded_data_length.
        store.handle_notification(&json!({
            "key": "b64req", "phase": "response",
            "response": {
                "status": 200, "mime": "application/octet-stream",
                "headers": {"Content-Type": "application/octet-stream"},
                "body": b64, "body_encoding": "base64", "body_bytes": raw.len(),
                "body_truncated": false, "encoded_data_length": 4321
            }
        }));
        let row = store
            .query(&TrafficFilter::default())
            .into_iter()
            .find(|e| e.key == "b64req")
            .unwrap();
        assert_eq!(row.body_bytes, raw.len() as u64);
        assert_eq!(row.wire_bytes, 4321);
        assert_eq!(row.size, 4321);

        // Encoded length 0 -> size falls back to decoded body bytes.
        store.handle_notification(&json!({
            "key": "nowire", "phase": "response",
            "response": {
                "status": 200, "headers": {},
                "body": "hello", "body_encoding": "text", "encoded_data_length": 0
            }
        }));
        let row = store
            .query(&TrafficFilter::default())
            .into_iter()
            .find(|e| e.key == "nowire")
            .unwrap();
        assert_eq!(row.body_bytes, 5);
        assert_eq!(row.wire_bytes, 5, "encoded_data_length 0 is unknown -> body_bytes");
        assert_eq!(row.size, 5);

        // body_unavailable parsed for request; response defaults to false.
        store.handle_notification(&json!({
            "key": "unavail", "phase": "request",
            "request": {
                "method": "POST", "url": "http://x.test/no-postdata", "headers": {},
                "body": null, "body_unavailable": true, "timestamp_ms": 12
            }
        }));
        let detail = store
            .get(
                store
                    .query(&TrafficFilter::default())
                    .into_iter()
                    .find(|e| e.key == "unavail")
                    .unwrap()
                    .id,
            )
            .unwrap();
        assert!(detail.request.as_ref().unwrap().body_unavailable);
        assert_eq!(detail.summary.body_bytes, 0);
        let j = serde_json::to_value(&detail).unwrap();
        assert_eq!(j["request"]["body_unavailable"], true);
        assert_eq!(j["body_bytes"], 0);
        assert_eq!(j["wire_bytes"], 0);
        assert_eq!(j["size"], 0);
    }

    #[test]
    fn body_partial_parsed_for_requests_and_defaults_false() {
        let store = TrafficStore::new(TrafficConfig::default());
        store.handle_notification(&json!({
            "key": "partial", "phase": "request",
            "request": {
                "method": "POST", "url": "http://x.test/upload",
                "headers": {"Content-Type": "multipart/form-data; boundary=b", "Content-Length": "244"},
                "body": "cGFydGlhbA==", "body_encoding": "base64", "body_bytes": 202,
                "body_truncated": false, "body_unavailable": false, "body_partial": true,
                "timestamp_ms": 1
            }
        }));
        store.handle_notification(&json!({
            "key": "partial", "phase": "response",
            "response": {
                "status": 200, "headers": {}, "body": "ok", "body_encoding": "text",
                "body_truncated": false, "body_partial": true, "encoded_data_length": 2
            }
        }));
        let detail = store.get(1).unwrap();
        assert!(detail.request.as_ref().unwrap().body_partial);
        assert!(!detail.response.as_ref().unwrap().body_partial, "response body_partial is always false");
        let j = serde_json::to_value(&detail).unwrap();
        assert_eq!(j["request"]["body_partial"], true);
        assert_eq!(j["response"]["body_partial"], false);

        // Legacy JSON lacking body_partial deserializes with the default false.
        let legacy: TrafficBody = serde_json::from_value(json!({
            "headers": {}, "body": "x", "body_encoding": "text", "body_truncated": false
        }))
        .unwrap();
        assert!(!legacy.body_partial);
        let legacy_old: TrafficBody = serde_json::from_value(json!({
            "headers": {}, "body": null, "body_encoding": "text", "body_truncated": false,
            "body_unavailable": true
        }))
        .unwrap();
        assert!(!legacy_old.body_partial);
    }

    #[test]
    fn migration_derives_body_and_wire_bytes_and_preserves_new_fields() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-sizes-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");

        // Old persisted entry: no body_bytes/wire_bytes, response body 10 bytes, old size 500.
        let old_with_response = json!({
            "id": 1, "key": "old1", "time": 100, "method": "GET", "url": "http://old.test/a",
            "host": "old.test", "path": "/a", "status": 200, "status_text": "OK", "mime": "text/plain",
            "size": 500, "duration_ms": 1.0, "ttfb_ms": 0.5, "resource_type": "Document", "state": "complete",
            "request": {"headers": {}, "body": null, "body_encoding": "text", "body_truncated": false},
            "response": {"headers": {}, "body": "0123456789", "body_encoding": "text", "body_truncated": false},
            "error": null
        });
        // Old persisted pending entry with request body: wire unknown -> size = body bytes.
        let old_pending = json!({
            "id": 2, "key": "old2", "time": 101, "method": "POST", "url": "http://old.test/b",
            "host": "old.test", "path": "/b", "status": null, "status_text": null, "mime": null,
            "size": 0, "duration_ms": null, "ttfb_ms": null, "resource_type": null, "state": "pending",
            "request": {"headers": {}, "body": "reqbody", "body_encoding": "text", "body_truncated": false},
            "response": null, "error": null
        });
        std::fs::write(
            &path,
            format!("{old_with_response}\n{old_pending}\n"),
        )
        .unwrap();

        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            let rows = store.query(&TrafficFilter::default());
            assert_eq!(rows.len(), 2);
            let with_resp = rows.iter().find(|r| r.key == "old1").unwrap();
            assert_eq!(with_resp.body_bytes, 10);
            assert_eq!(with_resp.wire_bytes, 500);
            assert_eq!(with_resp.size, 500);
            let pending = rows.iter().find(|r| r.key == "old2").unwrap();
            assert_eq!(pending.body_bytes, 7);
            assert_eq!(pending.wire_bytes, 7);
            assert_eq!(pending.size, 7);
            // Loaded legacy body_unavailable and body_partial default to false.
            let loaded_req = store.get(with_resp.id).unwrap().request.unwrap();
            assert!(!loaded_req.body_unavailable);
            assert!(!loaded_req.body_partial);
        }

        // New-format fields survive persist -> reopen.
        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            store.handle_notification(&json!({
                "key": "new1", "phase": "request",
                "request": {
                    "method": "POST", "url": "http://new.test/", "headers": {},
                    "body": "你好", "body_encoding": "text", "body_bytes": 6, "timestamp_ms": 200
                }
            }));
            store.handle_notification(&json!({
                "key": "new1", "phase": "response",
                "response": {
                    "status": 200, "headers": {}, "body": "abcd", "body_encoding": "text",
                    "body_bytes": 1234, "encoded_data_length": 1500
                }
            }));
        }
        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            let row = store
                .query(&TrafficFilter::default())
                .into_iter()
                .find(|r| r.key == "new1")
                .unwrap();
            assert_eq!(row.body_bytes, 1234);
            assert_eq!(row.wire_bytes, 1500);
            assert_eq!(row.size, 1500);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_id_tag_filter_migrate_and_project_mutations() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-proj-{}", uuid::Uuid::new_v4()));
        let path = dir.join("traffic.jsonl");
        let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        store.handle_notification_for_project(&req("pa", "GET", "http://a.test/1", 1), Some("sess-a"), Some("inst"), Some("proj-a"));
        store.handle_notification_for_project(&req("pb", "GET", "http://b.test/2", 2), Some("sess-b"), Some("inst"), Some("proj-b"));
        store.handle_notification_tagged(&req("pn", "GET", "http://n.test/3", 3), Some("sess-c"), Some("inst"));

        assert_eq!(store.count_by_project("proj-a"), 1);
        assert_eq!(store.count_by_project("proj-b"), 1);
        let by_a = store.query(&TrafficFilter { project_id: Some("proj-a".into()), ..Default::default() });
        assert_eq!(by_a.len(), 1);
        assert_eq!(by_a[0].key, "pa");
        assert_eq!(by_a[0].project_id.as_deref(), Some("proj-a"));

        // Migration backfills only the unattributed entry; idempotent afterwards.
        let changed = store.migrate_projects(|session| match session {
            Some("sess-c") => Some("proj-c".to_string()),
            _ => Some("proj-default".to_string()),
        });
        assert_eq!(changed, 1);
        assert_eq!(store.count_by_project("proj-c"), 1);
        assert_eq!(store.migrate_projects(|_| Some("other".to_string())), 0);

        // Persisted through a reload.
        let reloaded = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let rows = reloaded.query(&TrafficFilter { project_id: Some("proj-c".into()), ..Default::default() });
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "pn");

        // clear_project detaches entries (kept), remove_by_project deletes them.
        assert_eq!(reloaded.clear_project("proj-a"), 1);
        assert_eq!(reloaded.count_by_project("proj-a"), 0);
        assert_eq!(reloaded.len(), 3, "detached entry kept");
        let removed = reloaded.remove_by_project("proj-b");
        assert_eq!(removed, 1);
        assert_eq!(reloaded.len(), 2);
        let persisted = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        assert_eq!(persisted.len(), 2, "purge persisted to JSONL");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_replay_and_ws_carry_project_id() {
        let store = TrafficStore::new(TrafficConfig::default());
        let body = |b: &str| build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024);
        let summary = store.record_replay(
            "GET", "http://rep.test/", body("req"), body("resp"), 4, 200, "OK".into(), None, 5.0, None,
            Some("sess".into()), None, Some("proj-r".into()),
        );
        assert_eq!(summary.project_id.as_deref(), Some("proj-r"));
        assert_eq!(summary.owner, None, "legacy wrapper leaves owner unattributed");
        assert_eq!(store.get(summary.id).unwrap().summary.project_id.as_deref(), Some("proj-r"));

        // Owner-aware replay recording writes the caller id into the stored summary/detail.
        let owned = store.record_replay_with_owner(
            "POST", "http://rep.test/owned", body("req"), body("resp"), 4, 200, "OK".into(), None, 5.0, None,
            Some("sess".into()), None, Some("proj-r".into()), Some("subagent-7".into()),
        );
        assert_eq!(owned.owner.as_deref(), Some("subagent-7"));
        let detail = store.get(owned.id).unwrap();
        assert_eq!(detail.summary.owner.as_deref(), Some("subagent-7"));
        assert_eq!(serde_json::to_value(&detail).unwrap()["owner"], "subagent-7");

        store.handle_ws_notification_for_project(
            &json!({"socket_key":"w1","url":"wss://ws.test/","direction":"sent","opcode":1,"data":"hi","timestamp_ms":40}),
            Some("sess"), Some("inst"), Some("proj-w"),
        );
        let ws = store.query(&TrafficFilter::default()).into_iter().find(|s| s.key.starts_with("ws:")).unwrap();
        assert_eq!(ws.project_id.as_deref(), Some("proj-w"));
    }

    #[test]
    fn empty_response_body_preserves_request_body_bytes_and_storage() {
        let store = TrafficStore::new(TrafficConfig::default());
        // Request body 5 bytes, response 204 with no body and body_bytes=0.
        store.handle_notification(&json!({
            "key": "e1", "phase": "request",
            "request": {
                "method": "POST", "url": "http://e.test/api",
                "headers": {"Content-Type": "text/plain"}, "body": "hello",
                "body_encoding": "text", "body_bytes": 5, "timestamp_ms": 1
            }
        }));
        store.handle_notification(&json!({
            "key": "e1", "phase": "response",
            "response": {
                "status": 204, "status_text": "No Content", "headers": {},
                "body": null, "body_encoding": "text", "body_bytes": 0, "encoded_data_length": 0
            }
        }));
        let s = store.query(&TrafficFilter::default()).into_iter().next().unwrap();
        assert_eq!(s.body_bytes, 5, "empty response must not zero out request body bytes");
        assert_eq!(s.wire_bytes, 5);
        assert_eq!(s.size, 5);
        let d = store.get(s.id).unwrap();
        assert_eq!(d.request.unwrap().body.as_deref(), Some("hello"), "request body kept");
        assert!(d.response.unwrap().body.is_none());

        // Empty response body string (Some("")) with body_bytes=0 also falls back to request bytes.
        store.handle_notification(&json!({
            "key": "e2", "phase": "request",
            "request": {
                "method": "POST", "url": "http://e.test/api2", "headers": {},
                "body": "abc", "body_encoding": "text", "timestamp_ms": 2
            }
        }));
        store.handle_notification(&json!({
            "key": "e2", "phase": "response",
            "response": {
                "status": 200, "headers": {}, "body": "", "body_encoding": "text",
                "body_bytes": 0, "encoded_data_length": 0
            }
        }));
        let s2 = store.query(&TrafficFilter::default()).into_iter().find(|e| e.key == "e2").unwrap();
        assert_eq!(s2.body_bytes, 3);
        assert_eq!(s2.size, 3);
        let d2 = store.get(s2.id).unwrap();
        assert_eq!(d2.request.unwrap().body.as_deref(), Some("abc"));
        assert_eq!(d2.response.unwrap().body.as_deref(), Some(""));

        // A non-empty response body still wins over the request body.
        store.handle_notification(&json!({
            "key": "e3", "phase": "request",
            "request": {
                "method": "POST", "url": "http://e.test/api3", "headers": {},
                "body": "request-only", "body_encoding": "text", "body_bytes": 12, "timestamp_ms": 3
            }
        }));
        store.handle_notification(&json!({
            "key": "e3", "phase": "response",
            "response": {
                "status": 200, "headers": {}, "body": "resp", "body_encoding": "text",
                "body_bytes": 4, "encoded_data_length": 10
            }
        }));
        let s3 = store.query(&TrafficFilter::default()).into_iter().find(|e| e.key == "e3").unwrap();
        assert_eq!(s3.body_bytes, 4);
        assert_eq!(s3.wire_bytes, 10);
        assert_eq!(s3.size, 10);

        // Replay with an empty response body keeps the request body bytes too.
        let body = |b: &str| build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024);
        let summary = store.record_replay_with_owner(
            "POST", "http://r.test/", body("payload"), body(""), 0, 204, "No Content".into(), None, 1.0, None,
            None, None, None, Some("main".into()),
        );
        assert_eq!(summary.body_bytes, 7, "request payload bytes kept");
        assert_eq!(summary.size, 7);
        let rd = store.get(summary.id).unwrap();
        assert_eq!(rd.request.unwrap().body.as_deref(), Some("payload"));
        assert_eq!(rd.response.unwrap().body.as_deref(), Some(""));
    }

    #[test]
    fn migration_treats_empty_response_body_as_absent() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-empty-mig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        // Legacy entry (no body_bytes/wire_bytes) whose response body is an empty string.
        let legacy = json!({
            "id": 1, "key": "emptyresp", "time": 100, "method": "POST", "url": "http://old.test/a",
            "host": "old.test", "path": "/a", "status": 204, "status_text": "No Content", "mime": null,
            "size": 0, "duration_ms": 1.0, "ttfb_ms": 0.5, "resource_type": null, "state": "complete",
            "request": {"headers": {}, "body": "reqbody", "body_encoding": "text", "body_truncated": false},
            "response": {"headers": {}, "body": "", "body_encoding": "text", "body_truncated": false},
            "error": null
        });
        std::fs::write(&path, format!("{legacy}\n")).unwrap();
        let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let row = store.query(&TrafficFilter::default()).into_iter().next().unwrap();
        assert_eq!(row.body_bytes, 7, "request body bytes survive empty response migration");
        assert_eq!(row.wire_bytes, 7);
        assert_eq!(row.size, 7);
        let detail = store.get(1).unwrap();
        assert_eq!(detail.request.unwrap().body.as_deref(), Some("reqbody"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_q_matches_frontend_search_and_query_page_reports_skipped() {
        let store = TrafficStore::new(TrafficConfig::default());
        store.handle_notification(&req("q1", "POST", "http://alpha.test/api/login", 10));
        store.handle_notification(&res("q1", 200, "ok"));
        store.handle_notification(&req("q2", "GET", "http://beta.test/items", 11));
        store.handle_ws_notification(
            &json!({"socket_key":"s1","url":"wss://socket.test/ws","direction":"sent","opcode":1,"data":"hi","timestamp_ms":12}),
            None, None,
        );
        let ids = |q: &str| -> Vec<u64> {
            store
                .query(&TrafficFilter { q: Some(q.to_string()), ..TrafficFilter::default() })
                .into_iter()
                .map(|s| s.id)
                .collect()
        };
        // Mirrors the frontend haystack: url, path, method (+ ws/websocket tag), host.
        assert_eq!(ids("post"), vec![1]);
        assert_eq!(ids("alpha.test"), vec![1]);
        assert_eq!(ids("get"), vec![2]);
        assert_eq!(ids("beta.test"), vec![2]);
        assert_eq!(ids("websocket"), vec![3]);
        assert_eq!(ids("ws"), vec![3]);
        assert!(ids("delete").is_empty());

        // query() and query_details() must stay behaviorally identical for every filter shape.
        for filter in [
            TrafficFilter::default(),
            TrafficFilter { limit: 1, ..TrafficFilter::default() },
            TrafficFilter { limit: 0, ..TrafficFilter::default() },
            TrafficFilter { q: Some("websocket".into()), ..TrafficFilter::default() },
            TrafficFilter { q: Some("post".into()), ..TrafficFilter::default() },
            TrafficFilter { q: Some("alpha.test".into()), ..TrafficFilter::default() },
            TrafficFilter { method: Some("post".into()), status: Some(200), ..TrafficFilter::default() },
            TrafficFilter { host: Some("ALPHA".into()), ..TrafficFilter::default() },
        ] {
            let summaries = store.query(&filter);
            let from_details: Vec<TrafficSummary> = store
                .query_details(&filter)
                .into_iter()
                .map(|d| d.summary)
                .collect();
            assert_eq!(summaries, from_details, "filter mismatch: {filter:?}");
        }

        let (rows, skipped) = store.query_page(&TrafficFilter { limit: 2, ..TrafficFilter::default() });
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.iter().map(|s| s.id).collect::<Vec<_>>(), vec![3, 2]);
        assert_eq!(skipped, 1, "one matching entry omitted by limit");
        let (rows, skipped) = store.query_page(&TrafficFilter { limit: 0, ..TrafficFilter::default() });
        assert!(rows.is_empty());
        assert_eq!(skipped, 3);
        let (rows, skipped) = store.query_page(&TrafficFilter { limit: 10, ..TrafficFilter::default() });
        assert_eq!(rows.len(), 3);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn unassigned_filter_selects_entries_without_project_and_overrides_project_id() {
        let store = TrafficStore::new(TrafficConfig::default());
        store.handle_notification_for_project(&req("p1", "GET", "http://p.test/1", 1), None, None, Some("proj-a"));
        store.handle_notification_for_project(&req("p2", "GET", "http://p.test/2", 2), None, None, Some("proj-b"));
        store.handle_notification(&req("p3", "GET", "http://p.test/3", 3));

        let ids = |filter: &TrafficFilter| -> Vec<u64> {
            store.query(filter).into_iter().map(|s| s.id).collect()
        };
        let unassigned = TrafficFilter { unassigned: true, ..TrafficFilter::default() };
        assert_eq!(ids(&unassigned), vec![3]);
        // `unassigned` wins over `project_id` (same semantics as GET /api/vulns).
        let precedence = TrafficFilter {
            unassigned: true,
            project_id: Some("proj-a".into()),
            ..TrafficFilter::default()
        };
        assert_eq!(ids(&precedence), vec![3]);
        let assigned = TrafficFilter { project_id: Some("proj-a".into()), ..TrafficFilter::default() };
        assert_eq!(ids(&assigned), vec![1]);
        // Explicit false keeps normal project filtering.
        let assigned_false = TrafficFilter { unassigned: false, ..assigned.clone() };
        assert_eq!(ids(&assigned_false), vec![1]);

        // query_details and query_page share the exact filter semantics.
        for filter in [&unassigned, &precedence, &assigned] {
            let summaries = store.query(filter);
            let from_details: Vec<TrafficSummary> =
                store.query_details(filter).into_iter().map(|d| d.summary).collect();
            assert_eq!(summaries, from_details, "filter mismatch: {filter:?}");
        }
        let (rows, skipped) = store.query_page(&TrafficFilter { limit: 0, ..unassigned.clone() });
        assert!(rows.is_empty());
        assert_eq!(skipped, 1);
    }

    #[test]
    fn max_entries_zero_replay_is_not_stored_or_broadcast() {
        let store = TrafficStore::new(TrafficConfig { enabled: true, max_entries: 0, ..TrafficConfig::default() });
        let mut rx = store.subscribe();
        assert!(!store.handle_notification(&req("z1", "GET", "http://z.test/", 1)));
        let body = |b: &str| build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024);
        let summary = store.record_replay_with_owner(
            "GET", "http://rep.test/", body(""), body("ok"), 2, 200, "OK".into(), None, 1.0, None,
            None, None, None, Some("main".into()),
        );
        assert_eq!(summary.id, 0, "unstored replay has no id");
        assert!(store.is_empty());
        assert!(store.query(&TrafficFilter::default()).is_empty());
        assert!(rx.try_recv().is_err(), "no ghost SSE event for an unstored replay");
        // Ingest also stays a no-op (no events).
        assert!(!store.handle_ws_notification(
            &json!({"socket_key":"w","url":"wss://w.test/","data":"x","timestamp_ms":1}),
            None, None,
        ));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn project_mutations_emit_reset_sse_and_counts_are_exact() {
        let store = TrafficStore::new(TrafficConfig::default());
        let mut rx = store.subscribe();
        store.handle_notification_for_project(&req("a1", "GET", "http://a.test/1", 1), Some("s1"), Some("i"), Some("proj-a"));
        store.handle_notification_for_project(&req("b1", "GET", "http://b.test/1", 2), Some("s2"), Some("i"), Some("proj-b"));
        store.handle_notification_for_project(&req("a2", "GET", "http://a.test/2", 3), Some("s1"), Some("i"), Some("proj-a"));
        store.handle_ws_notification_for_project(
            &json!({"socket_key":"wa","url":"wss://a.test/ws","direction":"sent","opcode":1,"data":"hi","timestamp_ms":4}),
            Some("s1"), Some("i"), Some("proj-a"),
        );
        let body = |b: &str| build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024);
        store.record_replay_with_owner(
            "GET", "http://a.test/replay", body(""), body("ok"), 2, 200, "OK".into(), None, 1.0, None,
            Some("s1".into()), Some("i".into()), Some("proj-a".into()), Some("main".into()),
        );
        assert_eq!(store.len(), 5);
        while rx.try_recv().is_ok() {}

        // clear_project detaches proj-a (2 HTTP + 1 WS + 1 replay = 4) and publishes clear + updates.
        let changed = store.clear_project("proj-a");
        assert_eq!(changed, 4, "exact detached count");
        assert_eq!(store.count_by_project("proj-a"), 0);
        assert_eq!(store.len(), 5, "detached entries are kept");
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() { events.push(ev); }
        assert_eq!(events[0].action, "clear");
        assert_eq!(events.len(), 6, "clear + 5 remaining summaries");
        assert!(events[1..].iter().all(|e| e.action == "update"));
        let detached = events[1..].iter().find(|e| e.entry.as_ref().is_some_and(|s| s.key == "a1")).unwrap();
        assert_eq!(detached.entry.as_ref().unwrap().project_id, None);
        let other = events[1..].iter().find(|e| e.entry.as_ref().is_some_and(|s| s.key == "b1")).unwrap();
        assert_eq!(other.entry.as_ref().unwrap().project_id.as_deref(), Some("proj-b"));

        // remove_by_project purges proj-b (1 entry) and publishes clear + updates for the 4 left.
        let removed = store.remove_by_project("proj-b");
        assert_eq!(removed, 1, "exact purged count");
        assert_eq!(store.len(), 4);
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() { events.push(ev); }
        assert_eq!(events[0].action, "clear");
        assert_eq!(events.len(), 5, "clear + 4 remaining summaries");
        assert!(events[1..].iter().all(|e| e.action == "update"));
        assert!(events[1..].iter().all(|e| e.entry.as_ref().is_some_and(|s| s.key != "b1")));

        // No-op mutations emit nothing.
        assert_eq!(store.remove_by_project("missing"), 0);
        assert_eq!(store.clear_project("missing"), 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn clear_and_manual_id_range_never_reuse_or_collide_ids() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-ids-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // clear() persists next_id via the JSONL metadata line; reopening must not restart at 1.
        let clear_path = dir.join("clear.jsonl");
        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&clear_path);
            store.handle_notification(&req("k1", "GET", "http://h.test/1", 1));
            store.handle_notification(&req("k2", "GET", "http://h.test/2", 2));
            assert_eq!(store.query(&TrafficFilter::default())[0].id, 2);
            store.clear();
        }
        {
            let reopened = TrafficStore::new(TrafficConfig::default()).with_persist_path(&clear_path);
            assert_eq!(reopened.len(), 0);
            reopened.handle_notification(&req("k3", "GET", "http://h.test/3", 3));
            assert_eq!(reopened.query(&TrafficFilter::default())[0].id, 3, "id 3 not reused as 1");
        }

        // Purging the highest ids (project purge) also persists next_id; reopening continues at 6.
        let purge_path = dir.join("purge.jsonl");
        {
            let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&purge_path);
            store.handle_notification_for_project(&req("p1", "GET", "http://p.test/1", 1), Some("s"), Some("i"), Some("proj-a"));
            store.handle_notification_for_project(&req("p2", "GET", "http://p.test/2", 2), Some("s"), Some("i"), Some("proj-b"));
            store.handle_notification_for_project(&req("p3", "GET", "http://p.test/3", 3), Some("s"), Some("i"), Some("proj-b"));
            store.handle_ws_notification_for_project(
                &json!({"socket_key":"wb","url":"wss://p.test/ws","direction":"sent","opcode":1,"data":"hi","timestamp_ms":4}),
                Some("s"), Some("i"), Some("proj-b"),
            );
            let body = |b: &str| build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024);
            store.record_replay_with_owner(
                "GET", "http://p.test/replay", body(""), body("ok"), 2, 200, "OK".into(), None, 1.0, None,
                Some("s".into()), Some("i".into()), Some("proj-b".into()), Some("main".into()),
            );
            // 2 HTTP + 1 WS + 1 replay entries purged; exact count includes every entry type.
            assert_eq!(store.remove_by_project("proj-b"), 4);
        }
        {
            let reopened = TrafficStore::new(TrafficConfig::default()).with_persist_path(&purge_path);
            assert_eq!(reopened.len(), 1);
            reopened.handle_notification(&req("p4", "GET", "http://p.test/4", 4));
            let ids: Vec<u64> = reopened.query(&TrafficFilter::default()).into_iter().map(|s| s.id).collect();
            assert_eq!(ids, vec![6, 1], "purged ids 2..=5 are not reused");
        }

        // Ids at/above MANUAL_TRAFFIC_ID_BASE belong to synthetic manual traffic_ids: persisted
        // rows in that range are ignored and auto-allocation refuses to enter the range.
        let seed = TrafficStore::new(TrafficConfig::default());
        seed.handle_notification(&req("edge", "GET", "http://edge.test/", 1));
        let mut edge = seed.get(1).unwrap();
        edge.summary.id = MANUAL_TRAFFIC_ID_BASE - 1;
        edge.summary.key = "edge".into();
        let mut foreign = edge.clone();
        foreign.summary.id = MANUAL_TRAFFIC_ID_BASE + 5;
        foreign.summary.key = "foreign".into();
        let edge_path = dir.join("edge.jsonl");
        std::fs::write(
            &edge_path,
            format!("{}\n{}\n", serde_json::to_string(&edge).unwrap(), serde_json::to_string(&foreign).unwrap()),
        )
        .unwrap();
        let store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&edge_path);
        assert_eq!(store.len(), 1, "manual-range row skipped on load");
        assert_eq!(store.query(&TrafficFilter::default())[0].id, MANUAL_TRAFFIC_ID_BASE - 1);
        assert!(
            !store.handle_notification(&req("next", "GET", "http://edge.test/next", 2)),
            "auto-id allocation stops at the manual synthetic-id boundary"
        );
        assert_eq!(store.len(), 1);
        let body = |b: &str| build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024);
        let summary = store.record_replay_with_owner(
            "GET", "http://edge.test/replay", body(""), body("ok"), 2, 200, "OK".into(), None, 1.0, None,
            None, None, None, Some("main".into()),
        );
        assert_eq!(summary.id, 0, "no id allocated inside the manual range");

        // A metadata next_id inside the manual range is clamped to the boundary as well.
        let meta_path = dir.join("meta.jsonl");
        std::fs::write(
            &meta_path,
            format!("{}\n", json!({"__meta": {"next_id": MANUAL_TRAFFIC_ID_BASE + 100}})),
        )
        .unwrap();
        let meta_store = TrafficStore::new(TrafficConfig::default()).with_persist_path(&meta_path);
        assert!(!meta_store.handle_notification(&req("m1", "GET", "http://m.test/", 1)));
        assert!(meta_store.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn exchange(url: &str, method: &str, status: u16) -> NewTrafficExchange {
        let resp_headers = BTreeMap::from([("Content-Type".to_string(), "application/json".to_string())]);
        let req_headers = BTreeMap::from([("X-Test".to_string(), "1".to_string())]);
        NewTrafficExchange {
            owner: Some("main:bash-proxy".to_string()),
            session_id: Some("sess-x".to_string()),
            project_id: Some("proj-x".to_string()),
            method: method.to_string(),
            url: url.to_string(),
            status: Some(status),
            status_text: Some("OK".to_string()),
            mime: Some("application/json".to_string()),
            resource_type: Some("XHR".to_string()),
            duration_ms: Some(12.5),
            ttfb_ms: Some(3.25),
            request: Some(TrafficBody {
                headers: req_headers,
                body: Some("req-body".to_string()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            response: Some(TrafficBody {
                headers: resp_headers,
                body: Some("{\"ok\":true}".to_string()),
                body_encoding: BodyEncoding::Text,
                body_truncated: false,
                body_unavailable: false,
                body_partial: false,
            }),
            response_body_bytes: Some(11),
            request_body_bytes: Some(8),
            wire_bytes: Some(13),
            ..NewTrafficExchange::default()
        }
    }

    #[test]
    fn record_exchange_honors_enabled_max_entries_key_dedupe_sse_and_persistence() {
        // Disabled store / max_entries=0 reject without storing or broadcasting.
        let disabled = TrafficStore::new(TrafficConfig { enabled: false, ..TrafficConfig::default() });
        let mut rx = disabled.subscribe();
        assert!(disabled.record_exchange(exchange("http://a.test/1", "GET", 200)).is_none());
        assert!(disabled.is_empty());
        assert!(rx.try_recv().is_err());
        let zero = TrafficStore::new(TrafficConfig { max_entries: 0, ..TrafficConfig::default() });
        assert!(zero.record_exchange(exchange("http://a.test/1", "GET", 200)).is_none());
        assert!(zero.is_empty());

        // Enabled store: fields, sizes, body caps, SSE new/update, key dedupe, ring eviction.
        let dir = std::env::temp_dir().join(format!("oxsy-record-exchange-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        {
            let store = TrafficStore::new(TrafficConfig {
                enabled: true,
                max_entries: 2,
                max_body_bytes: 1024,
                ..TrafficConfig::default()
            })
            .with_persist_path(&path);
            let mut rx = store.subscribe();
            let first = store.record_exchange(exchange("http://a.test/1", "POST", 201)).unwrap();
            assert_eq!(first.id, 1);
            assert_eq!(first.source, "agent");
            assert_eq!(first.owner.as_deref(), Some("main:bash-proxy"));
            assert_eq!(first.session_id.as_deref(), Some("sess-x"));
            assert_eq!(first.project_id.as_deref(), Some("proj-x"));
            assert_eq!(first.key, "agent-1");
            assert_eq!(first.method, "POST");
            assert_eq!(first.url, "http://a.test/1");
            assert_eq!(first.host, "a.test");
            assert_eq!(first.path, "/1");
            assert_eq!(first.status, Some(201));
            assert_eq!(first.mime.as_deref(), Some("application/json"));
            assert_eq!(first.resource_type.as_deref(), Some("XHR"));
            assert_eq!(first.state, TrafficState::Complete);
            assert_eq!(first.duration_ms, Some(12.5));
            assert_eq!(first.ttfb_ms, Some(3.25));
            assert_eq!(first.body_bytes, 11, "explicit decoded response length");
            assert_eq!(first.wire_bytes, 13);
            assert_eq!(first.size, 13);
            let d = store.get(1).unwrap();
            assert_eq!(d.request.as_ref().unwrap().headers.get("X-Test").map(String::as_str), Some("1"));
            assert_eq!(d.request.as_ref().unwrap().body.as_deref(), Some("req-body"));
            assert_eq!(d.response.as_ref().unwrap().body.as_deref(), Some("{\"ok\":true}"));
            let ev = rx.try_recv().unwrap();
            assert_eq!(ev.action, "new");
            assert_eq!(ev.entry.as_ref().unwrap().id, 1);

            // Explicit key updates the existing entry in place (id stable, SSE `update`).
            let mut update = exchange("http://a.test/1", "POST", 202);
            update.key = Some("agent-1".to_string());
            let updated = store.record_exchange(update).unwrap();
            assert_eq!(updated.id, 1, "dedupe by explicit key");
            assert_eq!(updated.status, Some(202));
            assert_eq!(store.len(), 1);
            let ev = rx.try_recv().unwrap();
            assert_eq!(ev.action, "update");
            assert_eq!(ev.entry.as_ref().unwrap().status, Some(202));

            // Ring eviction keeps the newest `max_entries` and generates unique keys.
            let second = store.record_exchange(exchange("http://a.test/2", "GET", 200)).unwrap();
            let third = store.record_exchange(exchange("http://a.test/3", "GET", 200)).unwrap();
            assert_eq!((second.id, third.id), (2, 3));
            assert!(second.key.starts_with("agent-"));
            assert_eq!(store.len(), 2);
            assert!(store.get(1).is_none(), "oldest entry evicted");
            let ids: Vec<u64> = store.query(&TrafficFilter::default()).into_iter().map(|s| s.id).collect();
            assert_eq!(ids, vec![3, 2]);
        }

        // Persistence round-trip: newest entries + fields survive reopen; next_id continues at 4.
        {
            let reopened = TrafficStore::new(TrafficConfig {
                enabled: true,
                max_entries: 2,
                max_body_bytes: 1024,
                ..TrafficConfig::default()
            })
            .with_persist_path(&path);
            let rows = reopened.query(&TrafficFilter::default());
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].id, 3);
            assert_eq!(rows[0].source, "agent");
            assert_eq!(rows[0].owner.as_deref(), Some("main:bash-proxy"));
            assert_eq!(rows[0].session_id.as_deref(), Some("sess-x"));
            assert_eq!(rows[0].project_id.as_deref(), Some("proj-x"));
            assert_eq!(rows[0].resource_type.as_deref(), Some("XHR"));
            let d = reopened.get(3).unwrap();
            assert_eq!(d.response.unwrap().body.as_deref(), Some("{\"ok\":true}"));
            let fourth = reopened.record_exchange(exchange("http://a.test/4", "GET", 200)).unwrap();
            assert_eq!(fourth.id, 4, "ids stay monotonic after persist reload");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_exchange_applies_body_caps_and_script_cap() {
        let store = TrafficStore::new(TrafficConfig {
            enabled: true,
            max_entries: 10,
            max_body_bytes: 8,
            script_max_body_bytes: 16,
        });
        let long_body = |len: usize| "x".repeat(len);
        let mut ex = exchange("http://cap.test/plain", "POST", 200);
        ex.response = Some(TrafficBody {
            headers: BTreeMap::new(),
            body: Some(long_body(20)),
            body_encoding: BodyEncoding::Text,
            body_truncated: false,
            body_unavailable: false,
            body_partial: false,
        });
        ex.request = Some(TrafficBody {
            headers: BTreeMap::new(),
            body: Some(long_body(12)),
            body_encoding: BodyEncoding::Text,
            body_truncated: false,
            body_unavailable: false,
            body_partial: false,
        });
        ex.response_body_bytes = None;
        ex.request_body_bytes = None;
        ex.wire_bytes = None;
        let s = store.record_exchange(ex).unwrap();
        assert_eq!(s.body_bytes, 20, "full decoded length preserved before truncation");
        assert_eq!(s.wire_bytes, 20);
        let d = store.get(s.id).unwrap();
        let req = d.request.unwrap();
        assert_eq!(req.body.as_deref(), Some("xxxxxxxx"));
        assert!(req.body_truncated);
        let resp = d.response.unwrap();
        assert_eq!(resp.body.as_deref(), Some("xxxxxxxx"));
        assert!(resp.body_truncated);

        // Script resources use the larger script_max_body_bytes cap.
        let mut js = exchange("http://cap.test/app.js", "GET", 200);
        js.mime = Some("application/javascript".to_string());
        js.resource_type = Some("Script".to_string());
        js.response = Some(TrafficBody {
            headers: BTreeMap::new(),
            body: Some(long_body(40)),
            body_encoding: BodyEncoding::Text,
            body_truncated: false,
            body_unavailable: false,
            body_partial: false,
        });
        js.response_body_bytes = None;
        js.wire_bytes = None;
        let js_summary = store.record_exchange(js).unwrap();
        assert_eq!(js_summary.body_bytes, 40);
        let js_detail = store.get(js_summary.id).unwrap();
        let js_body = js_detail.response.unwrap();
        assert_eq!(js_body.body.as_deref().map(str::len), Some(16));
        assert!(js_body.body_truncated);
    }

    #[test]
    fn source_filter_and_q_match_source_and_owner() {
        let store = TrafficStore::new(TrafficConfig::default());
        store.handle_notification(&req("b1", "GET", "http://browser.test/a", 1));
        store.handle_notification(&res("b1", 200, "ok"));
        let body = |b: &str| {
            build_body_for_limit(BTreeMap::new(), Some(b.to_string()), BodyEncoding::Text, false, false, false, 1024)
        };
        store.record_replay_with_owner(
            "GET", "http://repeater.test/r", body(""), body("ok"), 2, 200, "OK".into(), None, 1.0, None,
            None, None, None, Some("main".into()),
        );
        store.record_exchange(NewTrafficExchange {
            owner: Some("sub:bash-proxy".to_string()),
            method: "GET".to_string(),
            url: "http://agent.test/x".to_string(),
            status: Some(200),
            status_text: Some("OK".to_string()),
            ..NewTrafficExchange::default()
        });

        let ids = |filter: &TrafficFilter| -> Vec<u64> {
            store.query(filter).into_iter().map(|s| s.id).collect()
        };
        let source = |src: &str| {
            ids(&TrafficFilter { source: Some(src.to_string()), ..TrafficFilter::default() })
        };
        assert_eq!(source("browser"), vec![1]);
        assert_eq!(source("repeater"), vec![2]);
        assert_eq!(source("agent"), vec![3]);
        assert!(source("AGENT").is_empty(), "source is an exact match");

        let q = |needle: &str| ids(&TrafficFilter { q: Some(needle.to_string()), ..TrafficFilter::default() });
        assert_eq!(q("bash-proxy"), vec![3], "q matches owner");
        assert_eq!(q("sub:"), vec![3]);
        assert_eq!(q("repeater"), vec![2], "q matches source");
        assert_eq!(q("browser"), vec![1]);
        assert_eq!(q("AGENT"), vec![3], "q is case-insensitive");

        // query / query_details / query_page share the source + q filter semantics.
        let filter = TrafficFilter {
            source: Some("agent".to_string()),
            q: Some("bash-proxy".to_string()),
            ..TrafficFilter::default()
        };
        assert_eq!(store.query(&filter), store.query_details(&filter).into_iter().map(|d| d.summary).collect::<Vec<_>>());
        let (rows, skipped) = store.query_page(&TrafficFilter { source: Some("agent".into()), limit: 0, ..TrafficFilter::default() });
        assert!(rows.is_empty());
        assert_eq!(skipped, 1);
    }

    #[test]
    fn sanitize_captured_headers_redacts_bounds_and_resource_type_inference() {
        let long = "v".repeat(MAX_CAPTURED_HEADER_VALUE_BYTES + 20);
        let map = sanitize_captured_headers([
            ("Authorization".to_string(), "Bearer super-secret".to_string()),
            ("Cookie".to_string(), "sid=secret".to_string()),
            ("X-Custom".to_string(), "one".to_string()),
            ("x-custom".to_string(), "two".to_string()),
            ("X-Long".to_string(), long),
            ("Set-Cookie".to_string(), "a=b".to_string()),
        ]);
        assert_eq!(map.get("Authorization").map(String::as_str), Some(REDACTED_HEADER_VALUE));
        assert_eq!(map.get("Cookie").map(String::as_str), Some(REDACTED_HEADER_VALUE));
        assert_eq!(map.get("Set-Cookie").map(String::as_str), Some(REDACTED_HEADER_VALUE));
        assert_eq!(map.get("X-Custom").map(String::as_str), Some("one, two"));
        let extra = sanitize_captured_headers([
            ("Api-Key".to_string(), "k".to_string()),
            ("X-Access-Token".to_string(), "t".to_string()),
            ("X-Api-Key".to_string(), "a".to_string()),
            ("X-Auth-Token".to_string(), "b".to_string()),
        ]);
        for name in ["Api-Key", "X-Access-Token", "X-Api-Key", "X-Auth-Token"] {
            assert_eq!(
                extra.get(name).map(String::as_str),
                Some(REDACTED_HEADER_VALUE),
                "{name} must be redacted"
            );
        }
        let xlong = map.get("X-Long").unwrap();
        assert!(xlong.len() > MAX_CAPTURED_HEADER_VALUE_BYTES);
        assert!(xlong.ends_with("…[truncated]"));
        assert!(!xlong.contains(&"v".repeat(MAX_CAPTURED_HEADER_VALUE_BYTES + 1)));

        assert_eq!(infer_resource_type(Some("text/html; charset=utf-8"), "http://h/").as_deref(), Some("Document"));
        assert_eq!(infer_resource_type(Some("application/javascript"), "http://h/app").as_deref(), Some("Script"));
        assert_eq!(infer_resource_type(Some("text/css"), "http://h/a").as_deref(), Some("Stylesheet"));
        assert_eq!(infer_resource_type(None, "http://h/logo.png").as_deref(), Some("Image"));
        assert_eq!(infer_resource_type(Some("application/json"), "http://h/api").as_deref(), Some("XHR"));
        assert_eq!(infer_resource_type(None, "http://h/unknown").as_deref(), Some("Other"));
    }

    #[test]
    fn build_body_sanitizes_captured_headers() {
        let store = TrafficStore::new(TrafficConfig::default());
        let long = "a".repeat(MAX_CAPTURED_HEADER_VALUE_BYTES + 64);
        store.handle_notification(&json!({
            "key": "hdr", "phase": "request",
            "request": {
                "method": "POST", "url": "http://h.test/",
                "headers": {
                    "Authorization": "Bearer secret-token",
                    "Cookie": "sid=secret",
                    "X-Trace": "ok",
                    "X-Long": long,
                },
                "body": "x", "body_encoding": "text", "timestamp_ms": 1
            }
        }));
        store.handle_notification(&json!({
            "key": "hdr", "phase": "response",
            "response": {
                "status": 200,
                "headers": {"Set-Cookie": "sid=1", "X-Ok": "1"},
                "body": "ok", "body_encoding": "text"
            }
        }));
        let detail = store.get(1).unwrap();
        let req = detail.request.unwrap();
        assert_eq!(
            req.headers.get("Authorization").map(String::as_str),
            Some(REDACTED_HEADER_VALUE)
        );
        assert_eq!(
            req.headers.get("Cookie").map(String::as_str),
            Some(REDACTED_HEADER_VALUE)
        );
        assert_eq!(req.headers.get("X-Trace").map(String::as_str), Some("ok"));
        let truncated = req.headers.get("X-Long").unwrap();
        assert!(truncated.ends_with("…[truncated]"), "{truncated}");
        assert!(truncated.len() <= MAX_CAPTURED_HEADER_VALUE_BYTES + 32);
        let resp = detail.response.unwrap();
        assert_eq!(
            resp.headers.get("Set-Cookie").map(String::as_str),
            Some(REDACTED_HEADER_VALUE)
        );
        assert_eq!(resp.headers.get("X-Ok").map(String::as_str), Some("1"));
    }

    #[test]
    fn jsonl_rewrites_are_atomic_and_leave_no_temp_files() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");

        let has_temp_leftover = |dir: &std::path::Path| -> Option<String> {
            std::fs::read_dir(dir).ok()?.find_map(|entry| {
                let name = entry.ok()?.file_name().to_string_lossy().into_owned();
                name.contains(".tmp-").then_some(name)
            })
        };

        // Duplicate/stale snapshot lines compacted on load via atomic rewrite, then append works.
        {
            let s = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
            s.handle_notification(&req("k1", "GET", "http://a.test/1", 1));
            s.handle_notification(&req("k2", "GET", "http://a.test/2", 2));
            s.handle_notification(&req("k1", "GET", "http://a.test/1", 3));
        }
        // Simulate stale duplicate lines + junk line directly on disk.
        let existing = std::fs::read_to_string(&path).unwrap();
        let first_line = existing.lines().next().unwrap().to_string();
        std::fs::write(&path, format!("{first_line}\n{first_line}\nnot-json\n{existing}")).unwrap();
        let reopened = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        assert_eq!(
            reopened.query(&TrafficFilter::default()).len(),
            2,
            "deduped by key on load"
        );
        let compacted = std::fs::read_to_string(&path).unwrap();
        assert_eq!(compacted.lines().count(), 3, "2 entries + meta: {compacted}");
        assert!(!compacted.contains("not-json"));
        assert!(
            compacted.lines().last().unwrap().contains("__meta"),
            "{compacted}"
        );
        assert!(has_temp_leftover(&dir).is_none(), "temp files cleaned up");

        // Append handle is reopened after compaction: a new entry lands on disk and survives reload.
        reopened.handle_notification(&req("k3", "GET", "http://a.test/3", 4));
        let reloaded = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let keys: Vec<String> = reloaded
            .query(&TrafficFilter::default())
            .into_iter()
            .map(|s| s.key)
            .collect();
        assert!(keys.contains(&"k3".to_string()), "{keys:?}");
        assert!(has_temp_leftover(&dir).is_none());

        // clear() is atomic (meta only) and reopens append: next entry persists and no temp stays.
        reloaded.clear();
        let cleared = std::fs::read_to_string(&path).unwrap();
        assert_eq!(cleared.lines().count(), 1, "{cleared}");
        assert!(cleared.trim().contains("__meta"), "{cleared}");
        assert!(has_temp_leftover(&dir).is_none());
        reloaded.handle_notification(&req("k4", "GET", "http://a.test/4", 5));
        let after_clear = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let keys: Vec<String> = after_clear
            .query(&TrafficFilter::default())
            .into_iter()
            .map(|s| s.key)
            .collect();
        assert_eq!(keys, vec!["k4".to_string()]);
        assert!(has_temp_leftover(&dir).is_none());

        // rewrite_snapshot (triggered by project removal) leaves no temp files and persists.
        after_clear.handle_notification_for_project(
            &req("p1", "GET", "http://p.test/1", 6),
            Some("s"),
            Some("i"),
            Some("proj-a"),
        );
        after_clear.handle_notification(&req("p0", "GET", "http://p.test/0", 7));
        assert_eq!(after_clear.remove_by_project("proj-a"), 1);
        let after_purge = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let keys: Vec<String> = after_purge
            .query(&TrafficFilter::default())
            .into_iter()
            .map(|s| s.key)
            .collect();
        assert_eq!(keys, vec!["p0".to_string(), "k4".to_string()]);
        assert!(has_temp_leftover(&dir).is_none());

        // Failure path: target is an existing directory -> rename fails, temp cleaned, old kept.
        let target_dir = dir.join("as-dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("keep.txt"), "old").unwrap();
        assert!(write_jsonl_atomic(&target_dir, "new-content").is_err());
        assert_eq!(std::fs::read_to_string(target_dir.join("keep.txt")).unwrap(), "old");
        assert!(has_temp_leftover(&dir).is_none(), "failed write cleans its temp file");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_redaction_covers_text_base64_ws_frames_and_short_secrets() {
        // Unique values so the process-wide redaction registry cannot affect other tests.
        let long_secret = "OXSY_REDACT_SECRET_ZQ9!".to_string();
        let short_secret = "ΩΩ".to_string();
        register_redaction_secrets([long_secret.clone(), short_secret.clone()]);

        let store = TrafficStore::new(TrafficConfig::default());
        // Text request body with both secrets.
        let text_body = format!("user=admin&pass={long_secret}&pin={short_secret}");
        store.handle_notification(&json!({
            "key": "s1", "phase": "request",
            "request": {
                "method": "POST", "url": "http://secret.test/login",
                "headers": {
                    "Api-Key": "raw-api-key-value",
                    "X-Access-Token": "raw-access-token",
                    "X-Custom": "keep"
                },
                "body": text_body, "body_encoding": "text", "timestamp_ms": 1
            }
        }));
        // Base64 response body whose decoded bytes contain the secret.
        let raw = format!("\u{0}prefix-{long_secret}-suffix\u{1}").into_bytes();
        store.handle_notification(&json!({
            "key": "s1", "phase": "response",
            "response": {
                "status": 200, "headers": {"Content-Type": "application/octet-stream"},
                "body": base64_encode(&raw), "body_encoding": "base64",
                "body_truncated": false, "encoded_data_length": raw.len()
            }
        }));
        // WS frame redaction: opcode 1 text and opcode 2 base64 binary.
        let ws_bin = format!("bin-{long_secret}-tail").into_bytes();
        store.handle_ws_notification(
            &json!({"socket_key": "ws-secret", "url": "wss://ws.test/", "direction": "sent",
                    "opcode": 1, "data": format!("hello {long_secret}"), "timestamp_ms": 10}),
            None,
            None,
        );
        store.handle_ws_notification(
            &json!({"socket_key": "ws-secret", "url": "wss://ws.test/", "direction": "received",
                    "opcode": 2, "data": base64_encode(&ws_bin), "timestamp_ms": 11}),
            None,
            None,
        );

        let detail = store.get(1).unwrap();
        let req = detail.request.unwrap();
        assert_eq!(req.headers.get("Api-Key").map(String::as_str), Some(REDACTED_HEADER_VALUE));
        assert_eq!(
            req.headers.get("X-Access-Token").map(String::as_str),
            Some(REDACTED_HEADER_VALUE)
        );
        assert_eq!(req.headers.get("X-Custom").map(String::as_str), Some("keep"));
        let req_text = req.body.unwrap();
        assert!(!req_text.contains(&long_secret), "text body leaked secret: {req_text}");
        assert!(!req_text.contains(&short_secret), "short secret leaked: {req_text}");
        assert!(req_text.contains(SECRET_REDACTED_VALUE));

        let resp = detail.response.unwrap();
        let decoded = base64_decode(resp.body.as_deref().unwrap()).unwrap();
        let decoded_text = String::from_utf8_lossy(&decoded);
        assert!(!decoded_text.contains(&long_secret), "base64 body leaked secret: {decoded_text:?}");
        assert!(decoded_text.contains(SECRET_REDACTED_VALUE), "{decoded_text:?}");
        // Non-secret bytes are preserved.
        assert!(decoded.starts_with(&[0]) && decoded.ends_with(&[1]));

        let ws = store
            .query(&TrafficFilter::default())
            .into_iter()
            .find(|s| s.key.starts_with("ws:"))
            .unwrap();
        let ws_detail = store.get(ws.id).unwrap();
        let text_frame = ws_detail.frames.iter().find(|f| f.opcode == 1).unwrap();
        assert!(!text_frame.data.contains(&long_secret), "WS text leaked: {}", text_frame.data);
        assert!(text_frame.data.contains(SECRET_REDACTED_VALUE));
        let bin_frame = ws_detail.frames.iter().find(|f| f.opcode == 2).unwrap();
        let bin_decoded = base64_decode(&bin_frame.data).unwrap();
        let bin_text = String::from_utf8_lossy(&bin_decoded);
        assert!(!bin_text.contains(&long_secret), "WS binary leaked: {bin_text:?}");
        assert!(bin_text.contains(SECRET_REDACTED_VALUE));
    }

    #[test]
    fn build_body_from_bytes_truncates_utf8_on_char_boundary_without_replacement() {
        let text = "你好世界"; // 12 bytes, 3 bytes per char
        let bytes = text.as_bytes();
        // max_body=4 lands inside the second character; must truncate to 3 bytes ("你").
        let body = build_body_from_bytes(BTreeMap::new(), bytes, bytes.len() as u64, Some("text/plain"), 4, false);
        assert_eq!(body.body_encoding, BodyEncoding::Text);
        assert_eq!(body.body.as_deref(), Some("你"));
        assert_eq!(body.body.as_deref().unwrap().len(), 3);
        assert!(!body.body.as_deref().unwrap().contains('\u{fffd}'));
        assert!(body.body_truncated);
        // max_body=7 -> two whole characters (6 bytes), no replacement char.
        let body7 = build_body_from_bytes(BTreeMap::new(), bytes, bytes.len() as u64, Some("text/plain"), 7, false);
        assert_eq!(body7.body.as_deref(), Some("你好"));
        assert_eq!(body7.body.as_deref().unwrap().len(), 6);
        assert!(body7.body_truncated);
        // Full body fits -> untouched and not truncated.
        let full = build_body_from_bytes(BTreeMap::new(), bytes, bytes.len() as u64, Some("text/plain"), 64, false);
        assert_eq!(full.body.as_deref(), Some(text));
        assert!(!full.body_truncated);
        // Non-textual invalid bytes stay base64.
        let bin = build_body_from_bytes(BTreeMap::new(), &[0, 255, 1, 2], 4, Some("application/octet-stream"), 16, false);
        assert_eq!(bin.body_encoding, BodyEncoding::Base64);
        assert_eq!(base64_decode(bin.body.as_deref().unwrap()).unwrap(), vec![0, 255, 1, 2]);
    }

    #[test]
    fn snapshot_rewrite_trigger_uses_growth_not_absolute_large_snapshot() {
        assert!(!should_rewrite_snapshot(0, 0));
        assert!(should_rewrite_snapshot(0, PERSIST_MAX_FILE_BYTES));
        assert!(should_rewrite_snapshot(PERSIST_REWRITE_AFTER_APPENDS, 0));
        assert!(!should_rewrite_snapshot(1, 1024));
    }

    #[test]
    fn record_exchange_reassigns_evicted_ids_in_order() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-exchange-evict-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        let store = TrafficStore::new(TrafficConfig {
            enabled: true,
            max_entries: 2,
            max_body_bytes: 1024,
            ..TrafficConfig::default()
        })
        .with_persist_path(&path);
        let mk = |key: &str, url: &str| NewTrafficExchange {
            key: Some(key.to_string()),
            url: url.to_string(),
            method: "GET".to_string(),
            status: Some(200),
            ..NewTrafficExchange::default()
        };
        let a = store.record_exchange(mk("a", "http://x.test/a")).unwrap();
        let b = store.record_exchange(mk("b", "http://x.test/b")).unwrap();
        let c = store.record_exchange(mk("c", "http://x.test/c")).unwrap();
        assert_eq!((a.id, b.id, c.id), (1, 2, 3));
        assert!(store.get(1).is_none(), "a evicted");

        // Updating the evicted key with an explicit key must allocate a fresh id and insert it
        // in ascending id order (not re-use the evicted id or push out of order).
        let a2 = store.record_exchange(mk("a", "http://x.test/a2")).unwrap();
        assert_eq!(a2.id, 4, "evicted key gets a fresh id");
        let ids: Vec<u64> = store
            .query(&TrafficFilter::default())
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids, vec![4, 3], "entries stay sorted by ascending id internally");
        assert_eq!(store.get(4).unwrap().summary.url, "http://x.test/a2");

        // Persisted reload keeps ascending order / max_entries (2) and next_id continues at 5.
        let reloaded = TrafficStore::new(TrafficConfig {
            enabled: true,
            max_entries: 2,
            max_body_bytes: 1024,
            ..TrafficConfig::default()
        })
        .with_persist_path(&path);
        let ids: Vec<u64> = reloaded
            .query(&TrafficFilter::default())
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(ids, vec![4, 3]);
        let next = reloaded.record_exchange(mk("next", "http://x.test/next")).unwrap();
        assert_eq!(next.id, 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_dedupes_same_key_by_max_id_not_last_line() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-dedupe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        let seed = TrafficStore::new(TrafficConfig::default());
        seed.handle_notification(&json!({
            "key": "dup", "phase": "request",
            "request": {"method": "GET", "url": "http://dup.test/v5", "headers": {}, "timestamp_ms": 1}
        }));
        seed.handle_notification(&json!({
            "key": "dup", "phase": "response",
            "response": {"status": 200, "status_text": "OK", "headers": {}, "body": "new", "body_encoding": "text", "encoded_data_length": 3}
        }));
        let mut newer = seed.get(1).unwrap();
        newer.summary.id = 5;
        newer.summary.url = "http://dup.test/v5".into();
        let mut older = newer.clone();
        older.summary.id = 3;
        older.summary.url = "http://dup.test/v3".into();
        older.summary.status = Some(500);
        // Appended out of order: newer id first, then a stale lower-id snapshot.
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&newer).unwrap(),
                serde_json::to_string(&older).unwrap()
            ),
        )
        .unwrap();
        let reopened = TrafficStore::new(TrafficConfig::default()).with_persist_path(&path);
        let rows = reopened.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, 5, "highest id wins for the same key");
        assert_eq!(rows[0].url, "http://dup.test/v5");
        assert_eq!(rows[0].status, Some(200));
        // Reload compacts the file to one snapshot line + meta.
        let compacted = std::fs::read_to_string(&path).unwrap();
        assert_eq!(compacted.lines().count(), 2, "{compacted}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn periodic_snapshot_rewrite_keeps_jsonl_bounded() {
        let dir = std::env::temp_dir().join(format!("oxsy-traffic-compact-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("traffic.jsonl");
        let store = TrafficStore::new(TrafficConfig {
            enabled: true,
            max_entries: 2,
            max_body_bytes: 1024,
            ..TrafficConfig::default()
        })
        .with_persist_path(&path);
        for i in 0..(PERSIST_REWRITE_AFTER_APPENDS as u64 + 10) {
            store.handle_notification(&json!({
                "key": format!("k{}", i % 3), "phase": "request",
                "request": {
                    "method": "GET", "url": format!("http://c.test/{i}"),
                    "headers": {}, "timestamp_ms": i
                }
            }));
        }
        assert_eq!(store.len(), 2);
        let content = std::fs::read_to_string(&path).unwrap();
        let lines = content.lines().count();
        assert!(
            lines <= PERSIST_REWRITE_AFTER_APPENDS as usize + 5,
            "append log must be compacted periodically, got {lines} lines"
        );
        // At most max_entries snapshots + meta remain after a rewrite/load.
        let reopened = TrafficStore::new(TrafficConfig {
            enabled: true,
            max_entries: 2,
            max_body_bytes: 1024,
            ..TrafficConfig::default()
        })
        .with_persist_path(&path);
        assert_eq!(reopened.len(), 2);
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after.lines().count(), 3, "compacted to 2 entries + meta: {after}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
