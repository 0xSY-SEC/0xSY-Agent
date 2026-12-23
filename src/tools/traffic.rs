//! Native traffic tools exposed to the agent (`traffic_query`, `traffic_get`, `traffic_replay`).
//!
//! Bound to the same `BrowserPool` / `TrafficStore` as `WebState` through the pool binding table
//! (keyed by `ToolContext.tools` / `ToolContext.tool_output_dir`), so queries and replays from
//! agent turns operate on the exact store shown in the web traffic panel. `traffic_replay` uses
//! the shared [`crate::traffic::replay::execute_replay`] engine (same SSRF policy, storage and
//! SSE notifications as `POST /api/traffic/replay`).

use crate::browser::{BrowserPool, resolve_pool_for_tool};
use crate::traffic::replay::{execute_replay, parse_replay_input};
use crate::traffic::{TrafficDetail, TrafficFilter};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;

/// Resolve pool for tool call, honoring an explicit `pool` override when set.
fn pool_for(tool_pool: &Option<Arc<BrowserPool>>, ctx: &ToolContext) -> Arc<BrowserPool> {
    resolve_pool_for_tool(tool_pool.as_ref(), ctx.tools.as_ref(), &ctx.cwd, &ctx.tool_output_dir)
}

// ---------------------------------------------------------------------------
// traffic_query
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct TrafficQueryTool {
    pool: Option<Arc<BrowserPool>>,
}

impl TrafficQueryTool {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

#[async_trait]
impl Tool for TrafficQueryTool {
    fn name(&self) -> &str {
        "traffic_query"
    }

    fn description(&self) -> &str {
        "Query captured browser/replay HTTP traffic (Burp-style traffic store). Filters (all optional): \
`method` (exact, case-insensitive), `status` (HTTP status code integer), `host` (substring), `url_contains` \
(substring of url/path; `q` also accepted), `session_id` (exact session id), `source` (browser|repeater), \
`limit` (default 50, max 500). Returns newest-first compact summary lines (one JSON object per line). \
Use `traffic_get` with an `id` for full headers and bodies, `traffic_replay` to resend/modify a request."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "method": { "type": "string", "description": "HTTP method filter (e.g. GET, POST)." },
                "status": { "type": "integer", "minimum": 0, "maximum": 65535, "description": "HTTP status code filter." },
                "host": { "type": "string", "description": "Case-insensitive substring of host." },
                "url_contains": { "type": "string", "description": "Case-insensitive substring of url/path." },
                "session_id": { "type": "string", "description": "Filter to one session id (exact match)." },
                "owner": { "type": "string", "description": "Filter to one tab owner (caller id like main or subagent id, exact match)." },
                "source": { "type": "string", "description": "Optional source filter: browser or repeater." },
                "limit": { "type": "integer", "minimum": 1, "description": "Max entries to return (default 50, max 500)." }
            }
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        if let Some(st) = input.get("status").filter(|v| !v.is_null()) {
            if st.as_u64().is_none_or(|n| n > 65_535) {
                return Err("traffic_query: `status` must be an HTTP status code integer (0..65535)".into());
            }
        }
        if let Some(l) = input.get("limit").filter(|v| !v.is_null()) {
            if l.as_u64().is_none_or(|n| n == 0) {
                return Err("traffic_query: `limit` must be a positive integer".into());
            }
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(e) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(e));
        }
        let pool = pool_for(&self.pool, ctx);
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 500) as usize;
        let filter = TrafficFilter {
            since: None,
            limit: 10_000,
            method: input.get("method").and_then(Value::as_str).map(str::to_string),
            status: input.get("status").and_then(Value::as_u64).map(|n| n as u16),
            host: input.get("host").and_then(Value::as_str).map(str::to_string),
            q: input
                .get("url_contains")
                .and_then(Value::as_str)
                .or_else(|| input.get("q").and_then(Value::as_str))
                .map(str::to_string),
            session_id: input.get("session_id").and_then(Value::as_str).map(str::to_string),
            owner: input.get("owner").and_then(Value::as_str).map(str::to_string),
        };
        let mut entries = pool.traffic_store().query(&filter);
        if let Some(src) = input.get("source").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            entries.retain(|e| e.source == src);
        }
        entries.truncate(limit);

        let mut out = format!("Found {} matching traffic entries (newest first):", entries.len());
        for e in &entries {
            let mut compact = json!({
                "id": e.id,
                "method": e.method,
                "status": e.status,
                "state": e.state.as_str(),
                "url": e.url,
                "mime": e.mime,
                "size": e.size,
                "source": e.source,
                "session_id": e.session_id,
            });
            if let Some(o) = e.owner.as_ref().filter(|o| !o.is_empty()) {
                compact["owner"] = json!(o);
            }
            if let Some(t) = e.tab_id.as_ref().filter(|t| !t.is_empty()) {
                compact["tab_id"] = json!(t);
            }
            out.push('\n');
            out.push_str(&compact.to_string());
        }
        Ok(ToolResult::ok(out).with_summary(format!("traffic_query → {} entries", entries.len())))
    }
}

// ---------------------------------------------------------------------------
// traffic_get
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct TrafficGetTool {
    pool: Option<Arc<BrowserPool>>,
}

impl TrafficGetTool {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

#[async_trait]
impl Tool for TrafficGetTool {
    fn name(&self) -> &str {
        "traffic_get"
    }

    fn description(&self) -> &str {
        "Get full request/response headers and bodies (plus WebSocket frames and error info when present) \
for one captured traffic entry by numeric `id` (from `traffic_query` or the traffic panel). Large bodies \
and frame lists are truncated for context size."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer", "minimum": 0, "description": "Numeric traffic entry id." }
            },
            "required": ["id"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        true
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        true
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        if input.get("id").and_then(Value::as_u64).is_none() {
            return Err("traffic_get: `id` is required and must be a non-negative integer".into());
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(e) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(e));
        }
        let id = input.get("id").and_then(Value::as_u64).unwrap_or(0);
        let pool = pool_for(&self.pool, ctx);
        let Some(detail) = pool.traffic_store().get(id) else {
            return Ok(ToolResult::error(format!("traffic entry {id} not found"))
                .with_summary(format!("traffic_get → {id} not found")));
        };
        let text = format_detail_for_model(&detail);
        Ok(ToolResult::ok(text).with_summary(format!("traffic_get → #{id}")))
    }
}

fn cut_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push_str("... [truncated]");
    }
    out
}

fn format_detail_for_model(d: &TrafficDetail) -> String {
    let mut req_v = Value::Null;
    if let Some(r) = &d.request {
        req_v = json!({
            "headers": r.headers,
            "body": r.body.as_deref().map(|b| cut_chars(b, 20_000)),
            "body_encoding": r.body_encoding.as_str(),
            "body_truncated": r.body_truncated,
        });
    }
    let mut res_v = Value::Null;
    if let Some(r) = &d.response {
        res_v = json!({
            "headers": r.headers,
            "body": r.body.as_deref().map(|b| cut_chars(b, 20_000)),
            "body_encoding": r.body_encoding.as_str(),
            "body_truncated": r.body_truncated,
        });
    }
    let frames_v = if d.frames.is_empty() {
        json!([])
    } else {
        let frames: Vec<Value> = d
            .frames
            .iter()
            .rev()
            .take(50)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|f| json!({"time": f.time, "direction": f.direction, "opcode": f.opcode, "data": cut_chars(&f.data, 500)}))
            .collect();
        json!(frames)
    };
    let out = json!({
        "id": d.summary.id,
        "url": d.summary.url,
        "method": d.summary.method,
        "status": d.summary.status,
        "status_text": d.summary.status_text,
        "mime": d.summary.mime,
        "state": d.summary.state.as_str(),
        "size": d.summary.size,
        "source": d.summary.source,
        "replayed_from": d.replayed_from,
        "session_id": d.summary.session_id,
        "owner": d.summary.owner,
        "tab_id": d.summary.tab_id,
        "error": d.error,
        "request": req_v,
        "response": res_v,
        "frames_total": d.frames.len(),
        "frames": frames_v,
    });
    serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
}

// ---------------------------------------------------------------------------
// traffic_replay
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct TrafficReplayTool {
    pool: Option<Arc<BrowserPool>>,
}

impl TrafficReplayTool {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

#[async_trait]
impl Tool for TrafficReplayTool {
    fn name(&self) -> &str {
        "traffic_replay"
    }

    fn description(&self) -> &str {
        "Replay (resend) a captured traffic request or a custom request through HTTP (Repeater). \
Provide `id` of an existing traffic entry (its method/url/headers/body/session_id are the base, overridden \
by any explicit fields) OR `url` directly. Optional: `method`, `headers` (object), `body` (string|null), \
`follow_redirects` (default false), `timeout_ms` (default 15000), `insecure_tls` (default false), \
`via` (reqwest|browser — browser runs fetch inside the page to reuse browser cookies). SSRF policy \
applies (private/metadata IPs blocked unless allowed). Result is recorded as a new repeater entry."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer", "minimum": 0, "description": "Existing traffic entry id to replay." },
                "url": { "type": "string", "description": "Target URL (required when `id` omitted; overrides entry URL otherwise)." },
                "method": { "type": "string", "description": "HTTP method override (e.g. GET, POST, PUT)." },
                "headers": { "type": "object", "additionalProperties": {"type": "string"}, "description": "Headers to send (replaces original headers when provided)." },
                "body": { "type": ["string", "null"], "description": "Request body to send (string or null)." },
                "follow_redirects": { "type": "boolean", "description": "Follow 3xx redirects (default false)." },
                "timeout_ms": { "type": "integer", "description": "Request timeout ms (default 15000)." },
                "insecure_tls": { "type": "boolean", "description": "Skip TLS certificate verification (default false)." },
                "via": { "type": "string", "enum": ["reqwest", "browser"], "description": "Replay transport (default reqwest)." }
            }
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        let has_id = input.get("id").and_then(Value::as_u64).is_some();
        let has_url = input
            .get("url")
            .and_then(Value::as_str)
            .is_some_and(|u| !u.trim().is_empty());
        if !has_id && !has_url {
            return Err("traffic_replay: provide `id` of an existing traffic entry or a non-empty `url`".into());
        }
        parse_replay_input(input).map(|_| ()).map_err(|e| format!("traffic_replay: {}", e.message))
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        // Subject is the raw target URL so rules like `traffic_replay(https://api.example.com/*)` match.
        input
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
            .or_else(|| input.get("id").and_then(Value::as_u64).map(|id| format!("id:{id}")))
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = match parse_replay_input(&input) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("traffic_replay: {}", e.message))),
        };
        let pool = pool_for(&self.pool, ctx);
        match execute_replay(&pool, &parsed).await {
            Ok(res) => {
                let mut text = serde_json::to_string_pretty(&res.response_json).unwrap_or_default();
                let header = format!(
                    "Replay recorded as traffic entry #{} (replayed_from: {})\n",
                    res.entry_id,
                    res.replayed_from.map(|v| v.to_string()).unwrap_or_else(|| "null".into())
                );
                text = format!("{header}{text}");
                Ok(ToolResult::ok(text).with_summary(format!("traffic_replay → entry #{}", res.entry_id)))
            }
            Err(e) => {
                Ok(ToolResult::error(format!("traffic_replay failed ({}): {}", e.status, e.message))
                    .with_summary(format!("traffic_replay failed ({})", e.status)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserManagerConfig;
    use crate::browser::policy::BrowserPolicyConfig;
    use crate::tools::util::test_support::TempDir;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_pool(policy: BrowserPolicyConfig) -> (Arc<TrafficStore>, Arc<BrowserPool>) {
        let dir = std::env::temp_dir().join(format!("oxsy-tp-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let base = BrowserManagerConfig {
            screenshot_dir: dir.join("browser"),
            policy,
            ..Default::default()
        };
        let pool = Arc::new(BrowserPool::new(
            base,
            Arc::clone(&traffic),
            dir.join("profiles"),
            dir.join("browser"),
        ));
        (traffic, pool)
    }

    fn sample_notif(key: &str, url: &str, method: &str) -> Value {
        json!({"key": key, "phase": "request", "request": {"method": method, "url": url, "headers": {"X-A": "1"}, "timestamp_ms": 100}})
    }

    #[test]
    fn tool_metadata_flags_and_validation() {
        let q = TrafficQueryTool::new();
        let g = TrafficGetTool::new();
        let r = TrafficReplayTool::new();
        assert_eq!(q.name(), "traffic_query");
        assert_eq!(g.name(), "traffic_get");
        assert_eq!(r.name(), "traffic_replay");
        assert!(q.is_read_only(&json!({})) && q.is_concurrency_safe(&json!({})));
        assert!(g.is_read_only(&json!({})) && g.is_concurrency_safe(&json!({})));
        assert!(!r.is_read_only(&json!({})) && !r.is_concurrency_safe(&json!({})));
        assert!(!q.should_defer() && !g.should_defer() && !r.should_defer());
        assert_eq!(
            r.permission_subject(&json!({"url": "https://example.com/api"})),
            Some("https://example.com/api".into())
        );

        let dir = TempDir::new("traffic-tools-validate");
        let ctx = dir.ctx();
        assert!(q.validate_input(&json!({"status": "abc"}), &ctx).is_err());
        assert!(q.validate_input(&json!({"method": "GET", "limit": 10}), &ctx).is_ok());
        assert!(g.validate_input(&json!({}), &ctx).is_err());
        assert!(g.validate_input(&json!({"id": 3}), &ctx).is_ok());
        assert!(r.validate_input(&json!({}), &ctx).is_err(), "replay needs id or url");
        assert!(r.validate_input(&json!({"url": "http://example.com/"}), &ctx).is_ok());
    }

    #[tokio::test]
    async fn query_and_get_tools_read_store() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        store.handle_notification_tagged(&sample_notif("q1", "http://a.test/one", "GET"), Some("s1"), Some("s1"));
        store.handle_notification_tagged(&sample_notif("q2", "http://b.test/two", "POST"), Some("s2"), Some("s2"));
        let dir = TempDir::new("traffic-tools-qg");
        let ctx = dir.ctx();

        let q = TrafficQueryTool::with_pool(pool.clone());
        let res = q.call(json!({"session_id": "s2"}), &ctx).await.unwrap();
        assert!(!res.is_error);
        assert!(res.content.contains("Found 1"), "{}", res.content);
        assert!(res.content.contains("http://b.test/two"), "{}", res.content);
        assert!(!res.content.contains("http://a.test/one"));

        let g = TrafficGetTool::with_pool(pool);
        let got = g.call(json!({"id": 1}), &ctx).await.unwrap();
        assert!(!got.is_error);
        assert!(got.content.contains("http://a.test/one"));
        assert!(got.content.contains("\"X-A\": \"1\""), "{}", got.content);

        let miss = g.call(json!({"id": 999}), &ctx).await.unwrap();
        assert!(miss.is_error && miss.content.contains("not found"));
    }

    #[tokio::test]
    async fn replay_tool_ssrf_blocks_metadata_and_private_by_policy() {
        let (_store, pool) = make_pool(BrowserPolicyConfig { block_private: true, ..Default::default() });
        let dir = TempDir::new("traffic-replay-ssrf");
        let ctx = dir.ctx();
        let r = TrafficReplayTool::with_pool(pool.clone());

        let res = r.call(json!({"url": "http://169.254.169.254/latest/meta-data/"}), &ctx).await.unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("403") && res.content.contains("policy"), "{}", res.content);

        let res2 = r.call(json!({"url": "http://127.0.0.1:1/"}), &ctx).await.unwrap();
        assert!(res2.is_error && res2.content.contains("blocked by policy"), "{}", res2.content);
    }

    #[tokio::test]
    async fn replay_tool_reqwest_against_local_server_records_repeater_entry() {
        // Small one-shot HTTP server on an ephemeral 127.0.0.1 port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = b"replayed-ok-body";
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let mut out = resp.into_bytes();
                out.extend_from_slice(body);
                let _ = stream.write_all(&out).await;
                let _ = stream.shutdown().await;
            }
        });

        // block_private=false for loopback test (metadata still blocked even then).
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let dir = TempDir::new("traffic-replay-local");
        let ctx = dir.ctx();
        let r = TrafficReplayTool::with_pool(pool);

        let res = r
            .call(json!({"url": format!("http://127.0.0.1:{port}/replayed"), "method": "post", "body": "x=1"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("Replay recorded as traffic entry #1"), "{}", res.content);
        assert!(res.content.contains("201") && res.content.contains("replayed-ok-body"), "{}", res.content);

        let entries = store.query(&TrafficFilter::default());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, "repeater");
        assert_eq!(entries[0].method, "POST");
        assert_eq!(entries[0].status, Some(201));

        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv).await;
    }
}
