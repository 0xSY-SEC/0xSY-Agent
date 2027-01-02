//! Native traffic tools exposed to the agent (`traffic_query`, `traffic_get`, `traffic_replay`,
//! `traffic_annotate`).
//!
//! Bound to the same `BrowserPool` / `TrafficStore` as `WebState` through the pool binding table
//! (keyed by `ToolContext.tools` / `ToolContext.tool_output_dir`), so queries and replays from
//! agent turns operate on the exact store shown in the web traffic panel. `traffic_replay` uses
//! the shared [`crate::traffic::replay::execute_replay`] engine (same SSRF policy, storage and
//! SSE notifications as `POST /api/traffic/replay`). `traffic_annotate` records vulnerability
//! findings into the pool's persistent [`crate::vulns::VulnStore`].

use crate::browser::{BrowserPool, resolve_pool_for_tool_scoped};
use crate::permissions::PermissionDecision;
use crate::traffic::replay::{
    BatchProbeItem, BatchProbeOutcome, BatchProbeSpec, ReplayCaller, ReplayError, ReplayInput,
    execute_batch_probes, execute_replay_with_scope, is_safe_probe_method, parse_replay_input,
};
use crate::traffic::{
    BodyEncoding, TrafficBody, TrafficDetail, TrafficFilter, TrafficStore, base64_decode,
    base64_encode, is_textual_mime, redact_json_secrets, redact_secret_bytes, redact_secret_text,
    redact_ws_payload, register_redaction_secrets, sanitize_captured_headers,
};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::vulns::{
    VULN_CATEGORY_KEYS, VULN_CONFIDENCES, VULN_VERDICT_KEYS, NewVuln, TrafficSnapshot, VulnFilter,
    VulnRecord, manual_poc_for, manual_traffic_id_for_project, repro_poc_from_detail,
    validate_category, validate_confidence, validate_verdict,
};
use async_trait::async_trait;
use serde_json::{Map, Value, json};
use std::sync::Arc;

/// Resolve pool for tool call, honoring an explicit `pool` override when set.
fn pool_for(
    tool_pool: &Option<Arc<BrowserPool>>,
    ctx: &ToolContext,
) -> Result<Arc<BrowserPool>, String> {
    resolve_pool_for_tool_scoped(
        tool_pool.as_ref(),
        ctx.tools.as_ref(),
        &ctx.cwd,
        &ctx.tool_output_dir,
        ctx.session_id.as_deref(),
        ctx.project_id.as_deref(),
        ctx.traffic.is_some(),
    )
    .map_err(|err| err.to_string())
}

fn ctx_project(ctx: &ToolContext) -> Option<String> {
    ctx.project_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
}

fn ctx_session(ctx: &ToolContext) -> Option<String> {
    ctx.session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn ctx_owner(ctx: &ToolContext) -> Option<String> {
    ctx.caller_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Register the pool's configured `sensitive_data` values for in-store redaction and return the
/// full active secret list (registered + env + pool).
fn pool_secrets(pool: &BrowserPool) -> Vec<String> {
    let extra: Vec<String> = pool
        .base_config()
        .sensitive_data
        .values()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    if !extra.is_empty() {
        register_redaction_secrets(extra.iter().cloned());
    }
    crate::traffic::merge_redaction_secrets(&extra)
}

/// Unified traffic/vuln ownership rule shared by `traffic_query` / `traffic_get` /
/// `traffic_annotate` / `traffic_replay` annotations and `js_analyze` (BUG-27, BUG-39).
///
/// * A project-scoped caller can access entries of the same project (matching the project
///   isolation model used by `traffic_query`); unassigned entries (`project_id = null`, e.g.
///   manual takeover tabs) are accessible only with `include_unassigned` AND when they belong to
///   the caller's own session.
/// * A project-less caller (CLI / unscoped) can access unassigned entries, or project-owned
///   entries belonging to its own session — never arbitrary project entries.
pub(crate) fn entry_accessible(
    entry_project: Option<&str>,
    entry_session: Option<&str>,
    caller_project: Option<&str>,
    caller_session: Option<&str>,
    include_unassigned: bool,
) -> bool {
    fn norm(value: Option<&str>) -> Option<&str> {
        value.map(str::trim).filter(|v| !v.is_empty())
    }
    let entry_project = norm(entry_project);
    let entry_session = norm(entry_session);
    let caller_project = norm(caller_project);
    let caller_session = norm(caller_session);
    match caller_project {
        Some(caller) => {
            if entry_project == Some(caller) {
                true
            } else if entry_project.is_none() {
                include_unassigned
                    && entry_session.is_some()
                    && caller_session.is_some()
                    && entry_session == caller_session
            } else {
                false
            }
        }
        None => match entry_project {
            None => true,
            Some(_) => {
                entry_session.is_some()
                    && caller_session.is_some()
                    && entry_session == caller_session
            }
        },
    }
}

/// [`entry_accessible`] plus a same-session requirement when both the entry and the caller carry
/// a session id. Used by `js_analyze` so intel from another session of the same project is never
/// mixed into the caller's sitemap/blackboard (BUG-39).
pub(crate) fn entry_accessible_in_session(
    entry_project: Option<&str>,
    entry_session: Option<&str>,
    caller_project: Option<&str>,
    caller_session: Option<&str>,
    include_unassigned: bool,
) -> bool {
    if !entry_accessible(
        entry_project,
        entry_session,
        caller_project,
        caller_session,
        include_unassigned,
    ) {
        return false;
    }
    fn norm(value: Option<&str>) -> Option<&str> {
        value.map(str::trim).filter(|v| !v.is_empty())
    }
    match (norm(entry_session), norm(caller_session)) {
        (Some(entry), Some(caller)) => entry == caller,
        _ => true,
    }
}

/// Back-compat wrapper for the common (non-unassigned) access check.
fn entry_in_caller_scope(
    entry_project: Option<&str>,
    entry_session: Option<&str>,
    caller_project: Option<&str>,
    caller_session: Option<&str>,
) -> bool {
    entry_accessible(
        entry_project,
        entry_session,
        caller_project,
        caller_session,
        false,
    )
}

fn sanitize_output_headers(
    headers: &std::collections::BTreeMap<String, String>,
    secrets: &[String],
) -> serde_json::Value {
    let mut map = sanitize_captured_headers(headers.clone());
    for value in map.values_mut() {
        if secrets.iter().any(|s| !s.is_empty() && value.contains(s.as_str())) {
            *value = redact_secret_text(value, secrets);
        }
    }
    json!(map)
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
(substring of url/path/method/host; `q` also accepted), `session_id` (exact session id), `project_id` \
(caller's project scope; when the caller is project-scoped this filter is fixed to the caller's project and \
cannot be widened), `owner` (exact caller/agent id), `source` (browser|repeater|agent), \
`limit` (default 50, max 500). `include_unassigned` (default false): when true, also include unattributed \
(`project_id = null`, e.g. manual takeover tab) entries belonging to the caller's session — without it, \
unassigned entries are hidden from project-scoped callers. Returns newest-first compact summary lines (one JSON object per line); \
when more entries match than `limit`, the header reports how many were skipped. \
Use `traffic_get` with an `id` for full headers and bodies, `traffic_replay` to resend/modify a request."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "method": { "type": "string", "description": "HTTP method filter (e.g. GET, POST)." },
                "status": { "type": "integer", "minimum": 0, "maximum": 65535, "description": "HTTP status code filter." },
                "host": { "type": "string", "description": "Case-insensitive substring of host." },
                "url_contains": { "type": "string", "description": "Case-insensitive substring of url/path/method/host." },
                "q": { "type": "string", "description": "Alias of `url_contains`." },
                "session_id": { "type": "string", "description": "Filter to one session id (exact match)." },
                "project_id": { "type": "string", "description": "Project scope filter (defaults to the caller project_id)." },
                "owner": { "type": "string", "description": "Filter to one tab owner (caller id like main or subagent id, exact match)." },
                "include_unassigned": { "type": "boolean", "description": "Also include unassigned (project_id=null) entries belonging to the caller's session (default false)." },
                "source": { "type": "string", "description": "Optional source filter: browser, repeater or agent." },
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
        let pool = match pool_for(&self.pool, ctx) {
            Ok(pool) => pool,
            Err(err) => {
                return Ok(ToolResult::error(format!("traffic_query: {err}"))
                    .with_summary("traffic_query: pool unavailable"))
            }
        };
        let secrets = pool_secrets(&pool);
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 500) as usize;
        // Project scope: a project-scoped caller's `ctx.project_id` is a hard filter that the
        // model cannot widen with an explicit `project_id`; unscoped callers may filter freely.
        let caller_project = ctx_project(ctx);
        let project_id = caller_project.clone().or_else(|| {
            input
                .get("project_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
        });
        let filter = TrafficFilter {
            since: None,
            limit: usize::MAX,
            method: input.get("method").and_then(Value::as_str).map(str::to_string),
            status: input.get("status").and_then(Value::as_u64).map(|n| n as u16),
            host: input.get("host").and_then(Value::as_str).map(str::to_string),
            q: input
                .get("url_contains")
                .and_then(Value::as_str)
                .or_else(|| input.get("q").and_then(Value::as_str))
                .map(str::to_string),
            session_id: input.get("session_id").and_then(Value::as_str).map(str::to_string),
            project_id: project_id.clone(),
            unassigned: false,
            owner: input.get("owner").and_then(Value::as_str).map(str::to_string),
            source: input.get("source").and_then(Value::as_str).map(str::to_string),
        };
        let include_unassigned = input
            .get("include_unassigned")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let caller_session = ctx_session(ctx);
        let mut entries = pool.traffic_store().query(&filter);
        // Apply the unified ownership rule (project + session) to query results as well, so an
        // out-of-scope entry can never leak through a model-supplied `session_id`/`project_id`
        // filter (BUG-27, BUG-39).
        entries.retain(|e| {
            entry_accessible(
                e.project_id.as_deref(),
                e.session_id.as_deref(),
                caller_project.as_deref(),
                caller_session.as_deref(),
                false,
            )
        });
        if include_unassigned
            && let Some(cs) = caller_session.as_deref()
        {
            // Unassigned entries (`project_id = null`, e.g. manual takeover tabs) are only
            // visible for the caller's own session (BUG-39).
            let unassigned_filter = TrafficFilter {
                session_id: Some(cs.to_string()),
                project_id: None,
                unassigned: true,
                limit: usize::MAX,
                ..filter.clone()
            };
            let mut seen: std::collections::HashSet<u64> =
                entries.iter().map(|e| e.id).collect();
            for item in pool.traffic_store().query(&unassigned_filter) {
                if entry_accessible(
                    item.project_id.as_deref(),
                    item.session_id.as_deref(),
                    caller_project.as_deref(),
                    Some(cs),
                    true,
                ) && seen.insert(item.id)
                {
                    entries.push(item);
                }
            }
            entries.sort_by(|a, b| b.id.cmp(&a.id));
        }
        let total_matches = entries.len();
        let skipped = total_matches.saturating_sub(limit);
        entries.truncate(limit);

        // One snapshot of annotations scoped to the same project, then per-entry lookup
        // (primary or related traffic id). Never pulls annotations from other projects.
        let vulns: Vec<VulnRecord> = if entries.is_empty() {
            Vec::new()
        } else {
            pool.vuln_store()
                .list(&VulnFilter {
                    project_id: project_id.clone(),
                    limit: usize::MAX,
                    ..Default::default()
                })
                .0
        };

        let mut out = if skipped > 0 {
            format!(
                "Found {total_matches} matching traffic entries (showing {}; {skipped} skipped; newest first):",
                entries.len()
            )
        } else {
            format!("Found {} matching traffic entries (newest first):", entries.len())
        };
        for e in &entries {
            let mut compact = json!({
                "id": e.id,
                "method": e.method,
                "status": e.status,
                "state": e.state.as_str(),
                "url": e.url,
                "mime": e.mime,
                "size": e.size,
                "body_bytes": e.body_bytes,
                "wire_bytes": e.wire_bytes,
                "source": e.source,
                "session_id": e.session_id,
                "project_id": e.project_id,
            });
            if let Some(o) = e.owner.as_ref().filter(|o| !o.is_empty()) {
                compact["owner"] = json!(o);
            }
            if let Some(t) = e.tab_id.as_ref().filter(|t| !t.is_empty()) {
                compact["tab_id"] = json!(t);
            }
            let annotations: Vec<Value> = vulns
                .iter()
                .filter(|v| v.traffic_id == e.id || v.related_traffic_ids.contains(&e.id))
                .map(|v| {
                    json!({
                        "id": v.id,
                        "category": v.category,
                        "verdict": v.verdict,
                    })
                })
                .collect();
            if !annotations.is_empty() {
                compact["annotations"] = json!(annotations);
            }
            redact_json_secrets(&mut compact, &secrets);
            out.push('\n');
            out.push_str(&compact.to_string());
        }
        let summary = if skipped > 0 {
            format!("traffic_query → {} entries ({} skipped)", entries.len(), skipped)
        } else {
            format!("traffic_query → {} entries", entries.len())
        };
        Ok(ToolResult::ok(out).with_summary(summary))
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
for one captured traffic entry by numeric `id` (from `traffic_query` or the traffic panel). Bodies are \
returned as decoded raw bytes and paginated: by default at most 8192 bytes per body are returned. Use \
`body_offset` (byte offset, default 0) and `body_limit` (max bytes per body, default 8192, clamped \
1..=65536) to page through larger bodies, and `which` (both|request|response, default both) to select \
which body to return. Each body includes `body_encoding` (text|base64), `body_truncated`, `body_partial` \
(true when the captured body is incomplete, e.g. multipart file content not captured by CDP; replaying \
unchanged will fail, provide explicit `body`), `body_offset`, `body_limit`, `body_total_bytes`, \
`body_unavailable`, `next_body_offset` (pass as the next `body_offset` when non-null) and `body_hint`. \
Frame lists are still truncated for context size."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer", "minimum": 0, "description": "Numeric traffic entry id." },
                "body_offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Byte offset into the decoded body (default 0)." },
                "body_limit": { "type": "integer", "minimum": 1, "maximum": 65536, "default": 8192, "description": "Maximum decoded body bytes to return per body (default 8192, clamped 1..=65536)." },
                "which": { "type": "string", "enum": ["both", "request", "response"], "default": "both", "description": "Which body to return (default both)." }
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
        if let Some(offset) = input.get("body_offset").filter(|v| !v.is_null()) {
            if offset.as_u64().is_none() {
                return Err("traffic_get: `body_offset` must be a non-negative integer".into());
            }
        }
        if let Some(limit) = input.get("body_limit").filter(|v| !v.is_null()) {
            if limit.as_u64().is_none() {
                return Err("traffic_get: `body_limit` must be a non-negative integer".into());
            }
        }
        if let Some(which) = input.get("which").filter(|v| !v.is_null()) {
            if !matches!(which.as_str(), Some("both" | "request" | "response")) {
                return Err("traffic_get: `which` must be one of \"both\", \"request\", \"response\"".into());
            }
        }
        Ok(())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(e) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(e));
        }
        let id = input.get("id").and_then(Value::as_u64).unwrap_or(0);
        let body_offset = input
            .get("body_offset")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(usize::MAX as u64) as usize;
        let body_limit = input
            .get("body_limit")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_BODY_LIMIT as u64)
            .clamp(1, MAX_BODY_LIMIT as u64) as usize;
        let which = input.get("which").and_then(Value::as_str).unwrap_or("both");
        let pool = match pool_for(&self.pool, ctx) {
            Ok(pool) => pool,
            Err(err) => {
                return Ok(ToolResult::error(format!("traffic_get: {err}"))
                    .with_summary("traffic_get: pool unavailable"))
            }
        };
        let secrets = pool_secrets(&pool);
        let caller_project = ctx_project(ctx);
        let caller_session = ctx_session(ctx);
        let Some(detail) = pool.traffic_store().get(id) else {
            return Ok(ToolResult::error(format!("traffic entry {id} not found"))
                .with_summary(format!("traffic_get → {id} not found")));
        };
        // Ownership check: callers only read entries inside their project/session scope
        // (out-of-scope entries are reported as not found). Unassigned entries
        // (`project_id = null`) belonging to the caller's own session — e.g. manual takeover
        // tabs surfaced by `traffic_query(include_unassigned=true)` — are readable (BUG-39).
        if !entry_accessible(
            detail.summary.project_id.as_deref(),
            detail.summary.session_id.as_deref(),
            caller_project.as_deref(),
            caller_session.as_deref(),
            true,
        ) {
            return Ok(ToolResult::error(format!("traffic entry {id} not found"))
                .with_summary(format!("traffic_get → {id} not found")));
        }
        let annotations: Vec<VulnRecord> = pool
            .vuln_store()
            .list_for_traffic(id)
            .into_iter()
            .filter(|v| {
                entry_in_caller_scope(
                    v.project_id.as_deref(),
                    v.session_id.as_deref(),
                    caller_project.as_deref(),
                    caller_session.as_deref(),
                )
            })
            .collect();
        let text = format_detail_for_model(&detail, body_offset, body_limit, which, &annotations, &secrets);
        Ok(ToolResult::ok(text).with_summary(format!("traffic_get → #{id}")))
    }
}

const DEFAULT_BODY_LIMIT: usize = 8192;
const MAX_BODY_LIMIT: usize = 65536;

fn cut_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push_str("... [truncated]");
    }
    out
}

fn format_byte_count(n: usize) -> String {
    if n >= 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{n} bytes")
    }
}

fn partial_body_warning(label: &str) -> String {
    format!(
        "{label} body is incomplete: some bytes (e.g. multipart file content) were not captured; replaying unchanged will fail — provide an explicit `body`."
    )
}

#[allow(clippy::too_many_arguments)]
fn make_body_hint(
    label: &str,
    total: usize,
    start: usize,
    end: usize,
    next: Option<usize>,
    capture_truncated: bool,
    limit: usize,
    unavailable: bool,
    partial: bool,
) -> Option<String> {
    let partial_note = partial.then(|| partial_body_warning(label));
    let base = if unavailable && total == 0 {
        Some(format!(
            "{label} body is unavailable (captured without body data)."
        ))
    } else if let Some(next) = next {
        Some(format!(
            "{label} body is {total} bytes ({}); showing bytes {start}-{end}. Request more with body_offset={next}&body_limit={limit}",
            format_byte_count(total)
        ))
    } else if start > 0 {
        Some(format!(
            "{label} body is {total} bytes ({}); showing bytes {start}-{end}. Set body_offset=0 to read from the start.",
            format_byte_count(total)
        ))
    } else if capture_truncated {
        Some(format!(
            "{label} body capture was truncated at {total} bytes; the remaining bytes were not captured."
        ))
    } else {
        None
    };
    match (base, partial_note) {
        (Some(base), Some(partial)) => Some(format!("{base} {partial}")),
        (Some(base), None) => Some(base),
        (None, Some(partial)) => Some(partial),
        (None, None) => None,
    }
}

fn format_body_block(
    label: &str,
    r: &TrafficBody,
    fallback_mime: Option<&str>,
    offset: usize,
    limit: usize,
    included: bool,
    secrets: &[String],
) -> Value {
    let mut stored: Vec<u8> = match r.body.as_deref() {
        Some(s) => match r.body_encoding {
            BodyEncoding::Base64 => base64_decode(s).unwrap_or_else(|_| s.as_bytes().to_vec()),
            BodyEncoding::Text => s.as_bytes().to_vec(),
        },
        None => Vec::new(),
    };
    // Second-pass secret redaction on output (covers captures stored before secrets were known).
    if !secrets.is_empty() && !stored.is_empty() {
        redact_secret_bytes(&mut stored, secrets);
    }
    let has_body = r.body.is_some();
    let total = stored.len();
    let mut fields = if !included {
        let hint = if r.body_partial {
            format!(
                "{label} body omitted by `which`; use which=both to include it. {}",
                partial_body_warning(label)
            )
        } else {
            format!("{label} body omitted by `which`; use which=both to include it.")
        };
        json!({
            "body": Value::Null,
            "body_encoding": r.body_encoding.as_str(),
            "body_truncated": r.body_truncated,
            "body_offset": offset,
            "body_limit": limit,
            "body_total_bytes": total,
            "body_unavailable": r.body_unavailable,
            "body_partial": r.body_partial,
            "next_body_offset": Value::Null,
            "body_hint": hint,
        })
    } else if !has_body {
        json!({
            "body": Value::Null,
            "body_encoding": r.body_encoding.as_str(),
            "body_truncated": r.body_truncated,
            "body_offset": offset,
            "body_limit": limit,
            "body_total_bytes": 0,
            "body_unavailable": r.body_unavailable,
            "body_partial": r.body_partial,
            "next_body_offset": Value::Null,
            "body_hint": make_body_hint(label, 0, offset, offset, None, r.body_truncated, limit, r.body_unavailable, r.body_partial),
        })
    } else {
        let mime = r
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .or(fallback_mime);
        let text_mode = match r.body_encoding {
            BodyEncoding::Text => true,
            BodyEncoding::Base64 => is_textual_mime(mime) && std::str::from_utf8(&stored).is_ok(),
        };
        let start_limit = offset.min(total);
        let end_limit = offset.saturating_add(limit).min(total);
        let (body_out, _returned_len, encoding_out, start, end) = if text_mode {
            let text = std::str::from_utf8(&stored).unwrap_or("");
            let mut start = start_limit;
            while start < total && !text.is_char_boundary(start) {
                start += 1;
            }
            let mut end = end_limit;
            if end < start {
                end = start;
            }
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            (text[start..end].to_string(), end - start, "text", start, end)
        } else {
            let raw = &stored[start_limit..end_limit];
            (base64_encode(raw), raw.len(), "base64", start_limit, end_limit)
        };
        let next = if end < total { Some(end) } else { None };
        // `body_truncated` reflects capture truncation only; pagination is reported through
        // `next_body_offset` / `body_hint`, not as a truncated capture flag.
        let truncated = r.body_truncated;
        let hint = make_body_hint(
            label,
            total,
            start,
            end,
            next,
            r.body_truncated,
            limit,
            r.body_unavailable,
            r.body_partial,
        );
        json!({
            "body": body_out,
            "body_encoding": encoding_out,
            "body_truncated": truncated,
            "body_offset": start,
            "body_limit": limit,
            "body_total_bytes": total,
            "body_unavailable": r.body_unavailable,
            "body_partial": r.body_partial,
            "next_body_offset": next,
            "body_hint": hint,
        })
    };
    fields["headers"] = sanitize_output_headers(&r.headers, secrets);
    fields
}

fn format_detail_for_model(
    d: &TrafficDetail,
    body_offset: usize,
    body_limit: usize,
    which: &str,
    annotations: &[VulnRecord],
    secrets: &[String],
) -> String {
    let include_request = which != "response";
    let include_response = which != "request";
    let mut req_v = Value::Null;
    if let Some(r) = &d.request {
        req_v = format_body_block("Request", r, None, body_offset, body_limit, include_request, secrets);
    }
    let mut res_v = Value::Null;
    if let Some(r) = &d.response {
        res_v = format_body_block(
            "Response",
            r,
            d.summary.mime.as_deref(),
            body_offset,
            body_limit,
            include_response,
            secrets,
        );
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
            .map(|f| {
                let data = redact_ws_payload(&f.data, f.opcode, secrets);
                json!({"time": f.time, "direction": f.direction, "opcode": f.opcode, "data": cut_chars(&data, 500)})
            })
            .collect();
        json!(frames)
    };
    let mut hints: Vec<String> = Vec::new();
    if let Some(h) = req_v.get("body_hint").and_then(Value::as_str) {
        hints.push(h.to_string());
    }
    if let Some(h) = res_v.get("body_hint").and_then(Value::as_str) {
        hints.push(h.to_string());
    }
    let body_hint: Value = if hints.is_empty() {
        Value::Null
    } else {
        json!(hints.join(" "))
    };
    let mut out = json!({
        "id": d.summary.id,
        "url": d.summary.url,
        "method": d.summary.method,
        "status": d.summary.status,
        "status_text": d.summary.status_text,
        "mime": d.summary.mime,
        "state": d.summary.state.as_str(),
        "size": d.summary.size,
        "body_bytes": d.summary.body_bytes,
        "wire_bytes": d.summary.wire_bytes,
        "which": which,
        "body_offset": body_offset,
        "body_limit": body_limit,
        "body_hint": body_hint,
        "source": d.summary.source,
        "replayed_from": d.replayed_from,
        "session_id": d.summary.session_id,
        "owner": d.summary.owner,
        "tab_id": d.summary.tab_id,
        "error": d.error,
        "request": req_v,
        "response": res_v,
        "frames_total": d.frames.len(),
        "frames_truncated": d.frames_truncated,
        "frames": frames_v,
        "annotations": annotations,
    });
    redact_json_secrets(&mut out, secrets);
    serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
}

// ---------------------------------------------------------------------------
// traffic_replay
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct AnnotateFields {
    category: String,
    verdict: String,
    confidence: Option<String>,
    param: Option<String>,
    payload: Option<String>,
    poc: Option<String>,
    note: Option<String>,
    related_traffic_ids: Vec<u64>,
}

fn opt_annotate_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.clone()))
            }
        }
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn parse_annotate_related(obj: &Map<String, Value>) -> Result<Vec<u64>, String> {
    match obj.get("related_traffic_ids") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                let id = item.as_u64().ok_or_else(|| {
                    "`related_traffic_ids` must be an array of non-negative integers".to_string()
                })?;
                ids.push(id);
            }
            Ok(ids)
        }
        Some(_) => Err("`related_traffic_ids` must be an array of non-negative integers".to_string()),
    }
}

/// Parse and validate the annotation fields shared by `traffic_annotate` and
/// `traffic_replay.annotate`.
fn parse_annotate_fields(obj: &Map<String, Value>, prefix: &str) -> Result<AnnotateFields, String> {
    let category = match obj.get("category") {
        Some(Value::String(s)) if !s.trim().is_empty() => {
            validate_category(s).map_err(|e| format!("{prefix}: {e}"))?
        }
        Some(Value::String(_)) | None => {
            return Err(format!(
                "{prefix}: `category` is required and must be a non-empty string"
            ));
        }
        Some(_) => return Err(format!("{prefix}: `category` must be a string")),
    };
    let verdict = match obj.get("verdict") {
        Some(Value::String(s)) if !s.trim().is_empty() => {
            validate_verdict(s).map_err(|e| format!("{prefix}: {e}"))?
        }
        Some(Value::String(_)) | None => {
            return Err(format!(
                "{prefix}: `verdict` is required and must be a non-empty string"
            ));
        }
        Some(_) => return Err(format!("{prefix}: `verdict` must be a string")),
    };
    let confidence = match obj.get("confidence") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => {
            Some(validate_confidence(s).map_err(|e| format!("{prefix}: {e}"))?)
        }
        Some(_) => return Err(format!("{prefix}: `confidence` must be a string")),
    };
    let param = opt_annotate_string(obj, "param").map_err(|e| format!("{prefix}: {e}"))?;
    let payload = opt_annotate_string(obj, "payload").map_err(|e| format!("{prefix}: {e}"))?;
    let poc = opt_annotate_string(obj, "poc").map_err(|e| format!("{prefix}: {e}"))?;
    let note = opt_annotate_string(obj, "note").map_err(|e| format!("{prefix}: {e}"))?;
    let related_traffic_ids =
        parse_annotate_related(obj).map_err(|e| format!("{prefix}: {e}"))?;
    Ok(AnnotateFields {
        category,
        verdict,
        confidence,
        param,
        payload,
        poc,
        note,
        related_traffic_ids,
    })
}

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

/// Effective method/URL a replay sends (mirrors `traffic::replay::resolve_input`). Used to
/// build a manual traffic id / PoC when the replay itself is not stored (`entry_id == 0`).
fn resolved_replay_target(parsed: &ReplayInput, store: &TrafficStore) -> (String, String) {
    let orig = parsed.id.and_then(|id| store.get(id));
    let url = parsed
        .url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .or_else(|| {
            orig.as_ref()
                .map(|d| d.summary.url.trim().to_string())
                .filter(|u| !u.is_empty())
        })
        .unwrap_or_default();
    let raw_method = parsed
        .method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .or_else(|| {
            orig.as_ref()
                .filter(|d| !d.summary.method.is_empty() && d.summary.method != "WS")
                .map(|d| d.summary.method.clone())
        })
        .unwrap_or_else(|| "GET".to_string());
    (raw_method.to_ascii_uppercase(), url)
}

/// Parse optional `annotate` + `annotate_target` from a `traffic_replay` input.
fn parse_replay_annotate(input: &Value) -> Result<Option<(AnnotateFields, String)>, String> {
    let target = match input.get("annotate_target").filter(|v| !v.is_null()) {
        None => "both".to_string(),
        Some(Value::String(s)) if matches!(s.as_str(), "original" | "replay" | "both") => s.clone(),
        Some(Value::String(other)) => {
            return Err(format!(
                "traffic_replay: invalid `annotate_target` `{other}` (expected original, replay or both)"
            ));
        }
        Some(_) => {
            return Err(
                "traffic_replay: `annotate_target` must be a string (original|replay|both)".into(),
            );
        }
    };
    match input.get("annotate").filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(Value::Object(obj)) => {
            let fields = parse_annotate_fields(obj, "traffic_replay annotate")?;
            Ok(Some((fields, target)))
        }
        Some(_) => Err("traffic_replay: `annotate` must be an object".into()),
    }
}

/// Parsed `traffic_replay.batch` object.
#[derive(Debug, Clone)]
struct BatchInput {
    base_url: String,
    paths: Vec<String>,
    wordlist: Option<String>,
    method: String,
    concurrency: usize,
    rate_per_sec: f64,
    timeout_ms: u64,
    max_paths: usize,
    allow_bypass: bool,
}

fn parse_batch_int(
    obj: &Map<String, Value>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match obj.get(key).filter(|v| !v.is_null()) {
        None => Ok(default),
        Some(v) => {
            let n = match v.as_i64() {
                Some(n) if n >= 0 => n as u64,
                _ => return Err(format!("`batch.{key}` must be an integer")),
            };
            if n < min {
                return Err(format!("`batch.{key}` must be >= {min}"));
            }
            Ok(n.min(max))
        }
    }
}

fn parse_batch_number(
    obj: &Map<String, Value>,
    key: &str,
    default: f64,
    min: f64,
    max: f64,
) -> Result<f64, String> {
    match obj.get(key).filter(|v| !v.is_null()) {
        None => Ok(default),
        Some(v) => {
            let n = v
                .as_f64()
                .filter(|n| n.is_finite())
                .ok_or_else(|| format!("`batch.{key}` must be a number"))?;
            if n < min {
                return Err(format!("`batch.{key}` must be >= {min}"));
            }
            Ok(n.min(max))
        }
    }
}

fn parse_batch_input(input: &Value) -> Result<BatchInput, String> {
    let batch = input
        .get("batch")
        .filter(|v| !v.is_null())
        .ok_or_else(|| "`batch` is required for batch mode".to_string())?
        .as_object()
        .ok_or_else(|| "`batch` must be an object".to_string())?;
    let base_url = match batch.get("base_url").filter(|v| !v.is_null()) {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        Some(Value::String(_)) => {
            return Err("`batch.base_url` must be a non-empty string".to_string());
        }
        Some(_) => return Err("`batch.base_url` must be a string".to_string()),
        None => return Err("`batch.base_url` is required".to_string()),
    };
    let paths = match batch.get("paths").filter(|v| !v.is_null()) {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| "`batch.paths` must be an array of strings".to_string())?;
                out.push(s.to_string());
            }
            out
        }
        Some(_) => return Err("`batch.paths` must be an array of strings".to_string()),
    };
    let wordlist = match batch.get("wordlist").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(s.trim().to_string()),
        Some(_) => return Err("`batch.wordlist` must be a string".to_string()),
    };
    let method = match batch.get("method").filter(|v| !v.is_null()) {
        None => "GET".to_string(),
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_ascii_uppercase(),
        Some(Value::String(_)) => {
            return Err("`batch.method` must be a non-empty string".to_string());
        }
        Some(_) => return Err("`batch.method` must be a string".to_string()),
    };
    let concurrency = parse_batch_int(batch, "concurrency", 4, 1, 8)? as usize;
    let rate_per_sec = parse_batch_number(batch, "rate_per_sec", 5.0, 0.5, 20.0)?;
    let timeout_ms = parse_batch_int(batch, "timeout_ms", 8_000, 1_000, 30_000)?;
    let max_paths = parse_batch_int(batch, "max_paths", 60, 1, 100)? as usize;
    let allow_bypass = match batch.get("allow_bypass").filter(|v| !v.is_null()) {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("`batch.allow_bypass` must be a boolean".to_string()),
    };
    Ok(BatchInput {
        base_url,
        paths,
        wordlist,
        method,
        concurrency,
        rate_per_sec,
        timeout_ms,
        max_paths,
        allow_bypass,
    })
}

/// Read a wordlist from `<cwd>/.0xsy/wordlists/<name>`, enforcing a safe filename and that the
/// canonicalized file stays inside the wordlists directory. Each non-empty, non-comment line is
/// treated as one path (`/` is prepended when missing).
fn load_wordlist_paths(cwd: &std::path::Path, name: &str) -> Result<Vec<String>, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("wordlist file name is empty".to_string());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        || name.contains("..")
    {
        return Err(format!(
            "invalid wordlist file name `{name}` (allowed characters: [A-Za-z0-9_.-], no `..`)"
        ));
    }
    let dir = cwd.join(".0xsy").join("wordlists");
    let dir_canon = std::fs::canonicalize(&dir)
        .map_err(|e| format!("wordlists directory `{}/.0xsy/wordlists` unavailable: {e}", cwd.display()))?;
    let path = dir.join(name);
    let path_canon = std::fs::canonicalize(&path)
        .map_err(|e| format!("wordlist `{name}` not found: {e}"))?;
    if !path_canon.starts_with(&dir_canon) {
        return Err(format!("wordlist `{name}` resolves outside the wordlists directory"));
    }
    if !path_canon.is_file() {
        return Err(format!("wordlist `{name}` is not a regular file"));
    }
    let text = std::fs::read_to_string(&path_canon)
        .map_err(|e| format!("failed to read wordlist `{name}`: {e}"))?;
    let mut paths = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('/') {
            paths.push(line.to_string());
        } else {
            paths.push(format!("/{line}"));
        }
    }
    Ok(paths)
}

fn batch_interesting(item: &BatchProbeItem) -> bool {
    !item.likely_soft_404
        && item.status.is_some()
        && item.status != Some(404)
        && item.error.is_none()
}

fn batch_outcome_json(outcome: &BatchProbeOutcome) -> Value {
    let baseline = match &outcome.baseline {
        Some(b) => {
            let mut obj = Map::new();
            obj.insert(
                "status".to_string(),
                b.status.map(Value::from).unwrap_or(Value::Null),
            );
            obj.insert("size".to_string(), json!(b.size));
            if let Some(err) = &b.error {
                obj.insert("error".to_string(), json!(err));
            }
            Value::Object(obj)
        }
        None => Value::Null,
    };
    let results = serde_json::to_value(&outcome.results).unwrap_or_else(|_| json!([]));
    let interesting: Vec<&BatchProbeItem> =
        outcome.results.iter().filter(|it| batch_interesting(it)).collect();
    let mut root = json!({
        "ok": true,
        "tested": outcome.results.len(),
        "rejected_paths": outcome.rejected_paths,
        "blocked_bypass": outcome.blocked_bypass,
        "baseline": baseline,
        "results": results,
        "interesting": interesting,
    });
    if outcome.cancelled {
        root["cancelled"] = json!(true);
    }
    root
}

/// Serialize compactly and keep the result under the 12KB budget by dropping trailing result
/// rows (marking `truncated`/`results_omitted`) only when needed.
fn compact_batch_json(mut value: Value) -> String {
    const LIMIT: usize = 12 * 1024;
    let mut text = serde_json::to_string(&value).unwrap_or_default();
    if text.len() <= LIMIT {
        return text;
    }
    let total = value
        .get("results")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let all_results = value["results"].as_array().cloned().unwrap_or_default();
    let mut keep = total;
    while keep > 0 {
        keep -= 1;
        let results: Vec<Value> = all_results.iter().take(keep).cloned().collect();
        let interesting: Vec<Value> = results
            .iter()
            .filter(|it| {
                !it.get("likely_soft_404").and_then(Value::as_bool).unwrap_or(false)
                    && it.get("status").and_then(Value::as_u64).is_some_and(|s| s != 404)
                    && it.get("error").is_none()
            })
            .cloned()
            .collect();
        value["results"] = Value::Array(results);
        value["interesting"] = Value::Array(interesting);
        value["truncated"] = json!(true);
        value["results_omitted"] = json!(total - keep);
        text = serde_json::to_string(&value).unwrap_or_default();
        if text.len() <= LIMIT {
            break;
        }
    }
    text
}

fn batch_error_tool_result(e: ReplayError) -> ToolResult {
    let summary = if e.status == 403 && e.message.contains("out of scope") {
        "traffic_replay: out of scope".to_string()
    } else if e.message.contains("bypass") || e.message.contains("allow_bypass") {
        "traffic_replay: bypass paths blocked".to_string()
    } else if e.message.contains("SRC mode") {
        "traffic_replay: SRC method rejected".to_string()
    } else {
        format!("traffic_replay failed ({})", e.status)
    };
    ToolResult::error(format!("traffic_replay failed ({}): {}", e.status, e.message))
        .with_summary(summary)
}

async fn run_batch_replay(
    tool_pool: &Option<Arc<BrowserPool>>,
    input: &Value,
    ctx: &ToolContext,
) -> Result<ToolResult, ToolError> {
    if input.get("id").filter(|v| !v.is_null()).is_some() {
        return Ok(ToolResult::error(
            "traffic_replay: `batch` cannot be combined with `id`",
        )
        .with_summary("traffic_replay: invalid batch input"));
    }
    if input.get("url").filter(|v| !v.is_null()).is_some() {
        return Ok(ToolResult::error(
            "traffic_replay: `batch` cannot be combined with `url`",
        )
        .with_summary("traffic_replay: invalid batch input"));
    }
    let spec = match parse_batch_input(input) {
        Ok(s) => s,
        Err(e) => {
            return Ok(ToolResult::error(format!("traffic_replay: {e}"))
                .with_summary("traffic_replay: invalid batch input"));
        }
    };
    let scope = match ctx.scope() {
        Some(s) if s.is_enforced() => s,
        _ => {
            return Ok(ToolResult::error(
                "batch probing requires project scope to be configured first (set project scope domains/cidrs)",
            )
            .with_summary("traffic_replay: scope required"));
        }
    };
    if let Err(e) = scope.check_url(&spec.base_url) {
        return Ok(ToolResult::error(format!(
            "traffic_replay failed (403): out of scope: base_url `{}` rejected: {e}",
            spec.base_url
        ))
        .with_summary("traffic_replay: out of scope"));
    }
    let src_mode = ctx
        .parent_agent
        .as_ref()
        .map(|p| p.engagement_mode.is_src())
        .unwrap_or(false);
    if reqwest::Method::from_bytes(spec.method.as_bytes()).is_err() {
        return Ok(ToolResult::error(format!(
            "traffic_replay: invalid HTTP `method` `{}`",
            spec.method
        ))
        .with_summary("traffic_replay: invalid batch input"));
    }
    let mut raw_paths = spec.paths.clone();
    if let Some(wordlist) = &spec.wordlist {
        match load_wordlist_paths(&ctx.cwd, wordlist) {
            Ok(paths) => raw_paths.extend(paths),
            Err(e) => {
                return Ok(ToolResult::error(format!("traffic_replay batch: {e}"))
                    .with_summary("traffic_replay: wordlist error"));
            }
        }
    }
    if raw_paths.is_empty() {
        return Ok(ToolResult::error(
            "traffic_replay batch: provide `batch.paths` or `batch.wordlist`",
        )
        .with_summary("traffic_replay: invalid batch input"));
    }
    let pool = match pool_for(tool_pool, ctx) {
        Ok(pool) => pool,
        Err(err) => {
            return Ok(ToolResult::error(format!("traffic_replay batch: {err}"))
                .with_summary("traffic_replay batch: pool unavailable"))
        }
    };
    let caller = ReplayCaller {
        project_id: ctx_project(ctx),
        session_id: ctx_session(ctx),
        owner: ctx_owner(ctx),
    };
    let probe_spec = BatchProbeSpec {
        base_url: spec.base_url,
        paths: raw_paths,
        method: spec.method,
        concurrency: spec.concurrency,
        rate_per_sec: spec.rate_per_sec,
        timeout_ms: spec.timeout_ms,
        max_paths: spec.max_paths,
        allow_bypass: spec.allow_bypass,
        src_mode,
    };
    let outcome = match execute_batch_probes(
        &pool,
        &probe_spec,
        &caller,
        &scope,
        ctx.cancel_flag(),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => return Ok(batch_error_tool_result(e)),
    };
    let interesting_count = outcome.results.iter().filter(|it| batch_interesting(it)).count();
    let value = batch_outcome_json(&outcome);
    let text = compact_batch_json(value);
    let mut summary = format!(
        "traffic_replay batch → tested {} ({} interesting)",
        outcome.results.len(),
        interesting_count
    );
    if outcome.cancelled {
        summary.push_str(" · cancelled");
    }
    Ok(ToolResult::ok(text).with_summary(summary))
}

/// Resolve the HTTP method a replay will actually use: `batch.method` for batch replays,
/// otherwise an explicit `method`, otherwise the original entry's method (when replaying by
/// `id`), defaulting to `GET`.
fn replay_effective_method(tool: &TrafficReplayTool, input: &Value, ctx: &ToolContext) -> String {
    if input.get("batch").filter(|v| !v.is_null()).is_some() {
        input
            .get("batch")
            .and_then(|b| b.get("method"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or("GET")
            .to_ascii_uppercase()
    } else if let Some(explicit) = input
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        explicit.to_ascii_uppercase()
    } else if let Some(id) = input.get("id").and_then(Value::as_u64) {
        pool_for(&tool.pool, ctx)
            .ok()
            .and_then(|pool| pool.traffic_store().get(id))
            .map(|d| d.summary.method.trim().to_string())
            .filter(|m| !m.is_empty() && m != "WS")
            .unwrap_or_else(|| "GET".to_string())
            .to_ascii_uppercase()
    } else {
        "GET".to_string()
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
`body_encoding` (`text`|`base64`, default text; base64 decodes the explicit `body` to raw bytes), \
`follow_redirects` (default false), `timeout_ms` (default 15000), `insecure_tls` (default false), \
`via` (reqwest|browser — browser runs fetch inside the page to reuse browser cookies). SSRF policy \
applies to the initial URL and to every redirect hop (reqwest follows redirects manually; browser mode \
rejects redirects because they cannot be policy-checked — use `via:\"reqwest\"`). An inherited captured \
body that is incomplete (`body_partial`, e.g. multipart file content not captured) or inconsistent with \
its Content-Length is rejected with 400 unless you provide an explicit `body`. Result is recorded as a new \
repeater entry attributed to the calling agent (`owner`). \
Optional `annotate` (category + verdict + confidence/param/payload/poc/note/related_traffic_ids) records a \
vulnerability annotation after a successful replay; `poc` is a directly reproducible PoC — prefer a raw HTTP/1.1 \
request packet (request line + headers + blank line + body, pasteable directly into Burp Repeater / Yakit), and \
only use a curl command or script when no HTTP packet can be produced; it is auto-generated (HTTP packet from the \
captured request, falling back to curl when the body is binary/partial) when omitted; `annotate_target` chooses original, \
replay or both (default both links the original and replay entries). In SRC mode both single replay \
and batch only allow methods GET, HEAD, OPTIONS. \
BATCH MODE: pass `batch` (mutually exclusive with `id`/`url`) for rate-limited path probing inside the \
project scope (requires an enforced project scope; returns compact JSON with per-path status/size/mime/\
traffic_id/location/duration_ms/likely_soft_404, baseline, rejected_paths, blocked_bypass and interesting). \
`batch.base_url` + `batch.paths` (single leading `/`, no full URLs/backslashes/control chars) and/or \
`batch.wordlist` (filename under cwd `.0xsy/wordlists/`); optional `method` (default GET; SRC mode only \
GET/HEAD/OPTIONS), `concurrency` 1-8 (default 4), `rate_per_sec` 0.5-20 (default 5), `timeout_ms` 1000-30000 \
(default 8000), `max_paths` 1-100 (default 60), `allow_bypass` (default false; red-team only, max 5 bypass-\
character variants; SRC mode always blocks them). Batch probes do not follow redirects and never write to \
the vulnerability library."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer", "minimum": 0, "description": "Existing traffic entry id to replay." },
                "url": { "type": "string", "description": "Target URL (required when `id` omitted; overrides entry URL otherwise)." },
                "method": { "type": "string", "description": "HTTP method override (e.g. GET, POST, PUT; SRC mode only allows GET, HEAD, OPTIONS)." },
                "headers": { "type": "object", "additionalProperties": {"type": "string"}, "description": "Headers to send (replaces original headers when provided)." },
                "body": { "type": ["string", "null"], "description": "Request body to send (string or null)." },
                "body_encoding": { "type": "string", "enum": ["text", "base64"], "description": "Encoding of an explicit `body` (default text; base64 decodes to raw bytes)." },
                "is_base64": { "type": "boolean", "description": "Alias for `body_encoding: \"base64\"`." },
                "follow_redirects": { "type": "boolean", "description": "Follow 3xx redirects (default false; every hop is policy-checked)." },
                "timeout_ms": { "type": "integer", "description": "Request timeout ms (default 15000)." },
                "insecure_tls": { "type": "boolean", "description": "Skip TLS certificate verification (default false)." },
                "via": { "type": "string", "enum": ["reqwest", "browser"], "description": "Replay transport (default reqwest)." },
                "annotate": {
                    "type": "object",
                    "description": "Optional vulnerability annotation to record after a successful replay.",
                    "properties": {
                        "category": { "type": "string", "enum": VULN_CATEGORY_KEYS, "description": "Vulnerability category." },
                        "verdict": { "type": "string", "enum": VULN_VERDICT_KEYS, "description": "Finding verdict." },
                        "confidence": { "type": "string", "enum": VULN_CONFIDENCES, "description": "Confidence level." },
                        "param": { "type": "string", "description": "Vulnerable parameter name." },
                        "payload": { "type": "string", "description": "Payload used." },
                        "poc": { "type": "string", "description": "Directly reproducible proof of concept. Prefer the raw HTTP/1.1 request packet (request line, headers, blank line, body) so it can be pasted straight into Burp Repeater / Yakit; use a curl command or standalone script only when no HTTP packet can be provided. Omit to auto-generate from the replayed request (raw HTTP packet, or curl when the body is binary/partial)." },
                        "note": { "type": "string", "description": "Evidence note." },
                        "related_traffic_ids": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "description": "Extra related traffic ids." }
                    },
                    "required": ["category", "verdict"]
                },
                "annotate_target": {
                    "type": "string",
                    "enum": ["original", "replay", "both"],
                    "default": "both",
                    "description": "Which traffic entry the annotation attaches to (default both links original and replay)."
                },
                "batch": {
                    "type": "object",
                    "description": "Rate-limited path probing mode (mutually exclusive with `id` and `url`). Requires an enforced project scope; probes are scope-checked, recorded with source `path_probe`, and analyzed for soft-404 responses. Does not follow redirects or write to the vulnerability library.",
                    "properties": {
                        "base_url": { "type": "string", "description": "Target base URL, e.g. https://target.com or https://target.com/prod-api." },
                        "paths": { "type": "array", "items": { "type": "string" }, "description": "Path list; each item must start with a single `/` (no `//host`, full URLs, backslashes or control characters)." },
                        "wordlist": { "type": "string", "description": "Optional wordlist filename under cwd .0xsy/wordlists/ (allowed characters [A-Za-z0-9_.-], no `..`)." },
                        "method": { "type": "string", "description": "Request method (default GET). Non-safe methods (PUT/PATCH/DELETE/POST etc.) trigger the remote write risk gate." },
                        "concurrency": { "type": "integer", "minimum": 1, "maximum": 8, "default": 4, "description": "Maximum concurrent probe requests (default 4)." },
                        "rate_per_sec": { "type": "number", "minimum": 0.5, "maximum": 20, "default": 5, "description": "Maximum requests per second (default 5)." },
                        "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 30000, "default": 8000, "description": "Per-request timeout in milliseconds (default 8000)." },
                        "max_paths": { "type": "integer", "minimum": 1, "maximum": 100, "default": 60, "description": "Maximum paths probed (default 60, hard cap 100)." },
                        "allow_bypass": { "type": "boolean", "default": false, "description": "Red-team mode only: explicitly allow up to 5 bypass-character variant paths (ghost chars, `;.`, etc.). Default false; SRC mode always blocks them." }
                    },
                    "required": ["base_url"]
                }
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
        if input.get("batch").filter(|v| !v.is_null()).is_some() {
            if input.get("id").filter(|v| !v.is_null()).is_some() {
                return Err("traffic_replay: `batch` cannot be combined with `id`".into());
            }
            if input.get("url").filter(|v| !v.is_null()).is_some() {
                return Err("traffic_replay: `batch` cannot be combined with `url`".into());
            }
            parse_batch_input(input).map(|_| ()).map_err(|e| format!("traffic_replay: {e}"))?;
            return Ok(());
        }
        let has_id = input.get("id").and_then(Value::as_u64).is_some();
        let has_url = input
            .get("url")
            .and_then(Value::as_str)
            .is_some_and(|u| !u.trim().is_empty());
        if !has_id && !has_url {
            return Err("traffic_replay: provide `id` of an existing traffic entry or a non-empty `url`".into());
        }
        parse_replay_input(input).map(|_| ()).map_err(|e| format!("traffic_replay: {}", e.message))?;
        parse_replay_annotate(input).map(|_| ())
    }

    fn check_permissions(&self, input: &Value, ctx: &ToolContext) -> PermissionDecision {
        // SRC SQL-injection depth guard: proof-only PoCs are allowed; deep extraction /
        // file / RCE / stacked destructive SQL / heavy time payloads are hard-denied.
        if ctx.engagement_mode().is_src()
            && let Some(reason) = crate::tools::sql_guard::detect_deep_sqli_replay_input(input)
        {
            return PermissionDecision::Deny(format!(
                "SRC mode 非破坏红线：检测到 SQL 注入深入利用（{reason}）；SRC 只允许证明性 PoC（报错/布尔/字面量 UNION/≤5s 延时），禁止数据提取、写文件、命令执行与堆叠写 SQL"
            ));
        }
        if ctx.engagement_mode().is_src()
            && let Some(reason) = crate::tools::rce_guard::detect_src_rce_post_exploit_value(input)
        {
            return PermissionDecision::Deny(format!(
                "SRC mode 非破坏红线：检测到 RCE 后利用/越界行为（{reason}）；SRC 只允许无害命令证明（id/whoami/hostname/echo），禁止读文件/Webshell/反弹Shell/提权/横向/持久化"
            ));
        }
        // SRC 允许写方法（DELETE/PUT/PATCH/POST 等），由远程写请求风险闸门做审批确认；
        // SQL 注入深入守卫仍为硬拒绝（见上）。
        PermissionDecision::Allow
    }

    fn permission_subject(&self, input: &Value) -> Option<String> {
        // Subject is the raw target URL so rules like `traffic_replay(https://api.example.com/*)` match.
        input
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
            .or_else(|| {
                input
                    .get("batch")
                    .and_then(|b| b.get("base_url"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| input.get("id").and_then(Value::as_u64).map(|id| format!("id:{id}")))
    }

    /// Replaying a non-safe HTTP method (anything but GET / HEAD / OPTIONS) is a high-risk
    /// operation. The method is resolved the same way as the SRC red line (explicit `method`,
    /// `batch.method`, the original entry's method, default GET).
    fn risk_assessment(&self, input: &Value, ctx: &ToolContext) -> Option<crate::tools::risk::RiskHit> {
        let method = replay_effective_method(self, input, ctx);
        if is_safe_probe_method(&method) {
            return None;
        }
        let target = self
            .permission_subject(input)
            .unwrap_or_default();
        Some(crate::tools::risk::RiskHit::new(
            crate::tools::risk::RiskLevel::High,
            crate::tools::risk::RiskCategory::RemoteDestructive,
            format!("重放 `{method}` 请求（非安全方法，可能修改目标数据）"),
            target,
        ))
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if input.get("batch").filter(|v| !v.is_null()).is_some() {
            return run_batch_replay(&self.pool, &input, ctx).await;
        }
        let mut parsed = match parse_replay_input(&input) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("traffic_replay: {}", e.message))),
        };
        let caller_project = ctx_project(ctx);
        let caller_session = ctx_session(ctx);
        let caller_owner = ctx_owner(ctx);
        // Caller identity comes from ToolContext and is never overridable by model input.
        if caller_project.is_some() {
            parsed.project_id = caller_project.clone();
        }
        if caller_session.is_some() {
            parsed.session_id = caller_session.clone();
        }
        if caller_owner.is_some() {
            parsed.owner = caller_owner.clone();
        }
        let caller = ReplayCaller {
            project_id: caller_project.clone(),
            session_id: caller_session.clone(),
            owner: caller_owner.clone(),
        };
        let annotation = match parse_replay_annotate(&input) {
            Ok(a) => a,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let pool = match pool_for(&self.pool, ctx) {
            Ok(pool) => pool,
            Err(err) => {
                return Ok(ToolResult::error(format!("traffic_replay: {err}"))
                    .with_summary("traffic_replay: pool unavailable"))
            }
        };
        let secrets = pool_secrets(&pool);
        let scope = ctx.scope();
        match execute_replay_with_scope(&pool, &parsed, &caller, scope.as_deref()).await {
            Ok(res) => {
                let mut response_json = res.response_json;
                redact_json_secrets(&mut response_json, &secrets);
                let mut text = serde_json::to_string_pretty(&response_json).unwrap_or_default();
                let header = if res.entry_id == 0 {
                    format!(
                        "Replay completed (traffic storage disabled or id space exhausted; not recorded; replayed_from: {})\n",
                        res.replayed_from.map(|v| v.to_string()).unwrap_or_else(|| "null".into())
                    )
                } else {
                    format!(
                        "Replay recorded as traffic entry #{} (replayed_from: {})\n",
                        res.entry_id,
                        res.replayed_from.map(|v| v.to_string()).unwrap_or_else(|| "null".into())
                    )
                };
                text = format!("{header}{text}");
                let mut summary = if res.entry_id == 0 {
                    "traffic_replay → completed (not recorded)".to_string()
                } else {
                    format!("traffic_replay → entry #{}", res.entry_id)
                };
                if let Some((fields, target)) = annotation {
                    let replay_id = res.entry_id;
                    let orig_id = res.replayed_from.or(parsed.id).filter(|id| *id != 0);
                    let stored_replay = replay_id != 0;
                    // Ownership gate (BUG-40): never anchor or link an annotation onto a
                    // `traffic_id` outside the caller's scope. Inaccessible original/related
                    // ids fall back to `replay_id` (or manual id) with an explicit warning.
                    let traffic_store = pool.traffic_store();
                    let id_in_caller_scope = |id: u64| -> bool {
                        traffic_store
                            .get(id)
                            .map(|d| {
                                entry_in_caller_scope(
                                    d.summary.project_id.as_deref(),
                                    d.summary.session_id.as_deref(),
                                    caller_project.as_deref(),
                                    caller_session.as_deref(),
                                )
                            })
                            .unwrap_or(false)
                    };
                    let mut scope_warnings: Vec<String> = Vec::new();
                    let usable_orig_id = match orig_id {
                        Some(oid) if id_in_caller_scope(oid) => Some(oid),
                        Some(oid) => {
                            scope_warnings.push(format!(
                                "original traffic #{oid} is outside the caller's project/session scope; annotation not attached to it"
                            ));
                            None
                        }
                        None => None,
                    };
                    // Storage disabled/exhausted (`entry_id == 0`): the replay has no traffic
                    // entry. Anchor the annotation on a synthetic manual id built from the
                    // resolved request instead of a ghost `traffic_id = 0` record.
                    let (resolved_method, resolved_url) = if stored_replay {
                        (String::new(), String::new())
                    } else {
                        resolved_replay_target(&parsed, traffic_store.as_ref())
                    };
                    let manual_id = (!stored_replay).then(|| {
                        manual_traffic_id_for_project(
                            caller_project.as_deref(),
                            &resolved_method,
                            &resolved_url,
                            &fields.category,
                            fields.param.as_deref(),
                        )
                    });
                    let fallback_anchor = || {
                        if stored_replay {
                            replay_id
                        } else {
                            manual_id.unwrap_or(replay_id)
                        }
                    };
                    let (primary, mut related): (u64, Vec<u64>) = match target.as_str() {
                        "replay" => {
                            let primary = fallback_anchor();
                            (primary, usable_orig_id.into_iter().collect())
                        }
                        _ => match usable_orig_id {
                            // "both" and "original" attach to the original entry and link the replay.
                            Some(oid) => {
                                let rel = if stored_replay && oid != replay_id { vec![replay_id] } else { Vec::new() };
                                (oid, rel)
                            }
                            None => (fallback_anchor(), Vec::new()),
                        },
                    };
                    for rid in &fields.related_traffic_ids {
                        let rid = *rid;
                        if (!stored_replay && rid == 0) || rid == primary || related.contains(&rid) {
                            continue;
                        }
                        let known_out_of_scope = traffic_store
                            .get(rid)
                            .is_some_and(|d| {
                                !entry_in_caller_scope(
                                    d.summary.project_id.as_deref(),
                                    d.summary.session_id.as_deref(),
                                    caller_project.as_deref(),
                                    caller_session.as_deref(),
                                )
                            });
                        if known_out_of_scope {
                            scope_warnings.push(format!(
                                "related traffic #{rid} is outside the caller's project/session scope; omitted from annotation"
                            ));
                            continue;
                        }
                        related.push(rid);
                    }
                    for w in &scope_warnings {
                        text.push_str(&format!("\nWarning: {w}."));
                    }
                    let primary_detail = traffic_store.get(primary);
                    let replay_detail = if stored_replay { traffic_store.get(replay_id) } else { None };
                    let attr_summary = primary_detail
                        .as_ref()
                        .map(|d| &d.summary)
                        .or_else(|| replay_detail.as_ref().map(|d| &d.summary));
                    let snapshot = if let Some(detail) = primary_detail.as_ref() {
                        TrafficSnapshot::from_detail(detail)
                    } else if !stored_replay {
                        TrafficSnapshot {
                            url: (!resolved_url.is_empty()).then(|| resolved_url.clone()),
                            method: (!resolved_method.is_empty()).then(|| resolved_method.clone()),
                            path: (!resolved_url.is_empty()).then(|| path_from_url(&resolved_url)),
                            session_id: ctx.session_id.clone(),
                            project_id: caller_project.clone(),
                            owner: ctx.caller_id.clone(),
                        }
                    } else {
                        TrafficSnapshot::default()
                    };
                    let auto_poc = if stored_replay {
                        replay_detail
                            .as_ref()
                            .or(primary_detail.as_ref())
                            .map(repro_poc_from_detail)
                    } else {
                        Some(manual_poc_for(&resolved_method, &resolved_url))
                    };
                    // Match `traffic_annotate` attribution: prefer the primary traffic summary
                    // (falling back to the replay summary), then the calling context.
                    let session_id = attr_summary
                        .and_then(|s| s.session_id.clone())
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| ctx.session_id.clone());
                    let owner = attr_summary
                        .and_then(|s| s.owner.clone())
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| ctx.caller_id.clone());
                    let poc_is_auto = fields.poc.is_none();
                    let new = NewVuln {
                        traffic_id: primary,
                        related_traffic_ids: related,
                        session_id,
                        project_id: caller_project
                            .clone()
                            .or_else(|| snapshot.project_id.clone()),
                        owner,
                        category: fields.category,
                        verdict: fields.verdict,
                        confidence: fields.confidence,
                        param: fields.param,
                        payload: fields.payload,
                        poc: fields.poc.or(auto_poc),
                        note: fields.note,
                        url: None,
                        method: None,
                        path: None,
                        author: ctx
                            .caller_id
                            .clone()
                            .or_else(|| Some("main".to_string())),
                    };
                    let record_result = if poc_is_auto {
                        pool.vuln_store().add_or_update_auto_poc(new, snapshot)
                    } else {
                        pool.vuln_store().add_or_update(new, snapshot)
                    };
                    let display_entry = if stored_replay { replay_id } else { primary };
                    match record_result {
                        Ok((record, updated)) => {
                            text.push_str(&format!(
                                "\nAnnotation recorded: #{} {} {} (updated: {})",
                                record.id, record.category, record.verdict, updated
                            ));
                            text.push('\n');
                            text.push_str(&serde_json::to_string(&record).unwrap_or_default());
                            summary = format!(
                                "traffic_replay → entry #{} · annotation #{} {} {}",
                                display_entry, record.id, record.category, record.verdict
                            );
                        }
                        Err(e) => {
                            text.push_str(&format!("\nAnnotation failed: {e}"));
                            summary = format!(
                                "traffic_replay → entry #{} · annotation failed",
                                display_entry
                            );
                        }
                    }
                }
                Ok(ToolResult::ok(text).with_summary(summary))
            }
            Err(e) => {
                let summary = if e.status == 403 && e.message.contains("out of scope") {
                    "traffic_replay: out of scope".to_string()
                } else {
                    format!("traffic_replay failed ({})", e.status)
                };
                Ok(ToolResult::error(format!("traffic_replay failed ({}): {}", e.status, e.message))
                    .with_summary(summary))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// traffic_annotate
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct TrafficAnnotateTool {
    pool: Option<Arc<BrowserPool>>,
}

/// Extract the path component (`/path?query` trimmed of query/fragment) from a URL string.
fn path_from_url(url: &str) -> String {
    let trimmed = url.trim();
    let rest = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    match rest.find('/') {
        Some(idx) => {
            let path = &rest[idx..];
            let path = path.split(['?', '#']).next().unwrap_or(path);
            if path.is_empty() { "/".to_string() } else { path.to_string() }
        }
        None => "/".to_string(),
    }
}

impl TrafficAnnotateTool {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

#[async_trait]
impl Tool for TrafficAnnotateTool {
    fn name(&self) -> &str {
        "traffic_annotate"
    }

    fn description(&self) -> &str {
        "Record a vulnerability finding or test result in the vulnerability library. Every confirmed \
or suspected finding must be recorded; findings that only appear in your final report are NOT saved \
to the vulnerability library. Two modes: (1) when the request was captured in the traffic store \
(browser / traffic_replay / web_fetch / bash proxy / traffic_get), pass `traffic_id`; (2) when you verified the finding \
outside the capture store (bash/curl/web_fetch/repeater scripts), omit `traffic_id` and pass `url` \
(optional `method`, default GET, and optional `path`); it is stored as a manual record with a \
synthetic traffic_id. Always give `category`, `verdict` and evidence (`param`, `payload`, `note`, \
optional `confidence`) AND `poc`: a directly reproducible proof of concept — prefer a raw HTTP/1.1 request \
packet (request line + headers + blank line + body, copy-pasteable straight into Burp Repeater / Yakit), and \
use a curl command or standalone script (full URL, method, headers/cookies and body) only when no HTTP packet \
can be produced. In `traffic_id` mode `poc` is auto-generated as a raw HTTP/1.1 request packet from the \
captured request when omitted (falling back to curl when the body is binary/partial); for manual `url` \
records include the full HTTP request packet (or curl) yourself because captured headers/body cannot be \
reconstructed — when omitted in manual `url` mode a minimal HTTP packet skeleton (request line + Host) is generated. \
Upserts per (traffic_id or url) + category: re-recording the same target and category updates the existing record and merges `related_traffic_ids`. \
Use verdict `confirmed` only when response evidence proves the vulnerability, `not_vulnerable` when tested \
with a negative result, and `suspected` when evidence is unclear."
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "traffic_id": { "type": "integer", "minimum": 0, "description": "Traffic entry id to annotate (use when the request is in the traffic store)." },
                "url": { "type": "string", "description": "Request URL for findings verified outside the traffic store (e.g. bash/curl/web_fetch). Omit traffic_id when using this." },
                "method": { "type": "string", "description": "HTTP method for url mode (default GET)." },
                "path": { "type": "string", "description": "URL path for url mode (optional; derived from url when omitted)." },
                "category": { "type": "string", "enum": VULN_CATEGORY_KEYS, "description": "Vulnerability category." },
                "verdict": { "type": "string", "enum": VULN_VERDICT_KEYS, "description": "Finding verdict." },
                "confidence": { "type": "string", "enum": VULN_CONFIDENCES, "description": "Confidence level (optional)." },
                "param": { "type": "string", "description": "Vulnerable parameter name (optional)." },
                "payload": { "type": "string", "description": "Payload used (optional)." },
                "poc": { "type": "string", "description": "Directly reproducible proof of concept. Prefer the raw HTTP/1.1 request packet (request line, headers, blank line, body) so it can be pasted straight into Burp Repeater / Yakit; use a curl command or standalone script only when no HTTP packet can be provided. Strongly recommended; in traffic_id mode it is auto-generated from the captured request (raw HTTP packet, or curl when the body is binary/partial) when omitted." },
                "note": { "type": "string", "description": "Evidence / reasoning note (optional)." },
                "related_traffic_ids": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "description": "Related traffic entry ids (optional)." }
            },
            "required": ["category", "verdict"]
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
        let Some(obj) = input.as_object() else {
            return Err("traffic_annotate: input must be a JSON object".into());
        };
        let mut has_traffic_id = false;
        let mut has_url = false;
        match obj.get("traffic_id") {
            None | Some(Value::Null) => {}
            Some(v) => {
                v.as_u64().ok_or_else(|| {
                    "traffic_annotate: `traffic_id` must be a non-negative integer".to_string()
                })?;
                has_traffic_id = true;
            }
        }
        match obj.get("url") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if !s.trim().is_empty() => has_url = true,
            Some(Value::String(_)) => {
                return Err("traffic_annotate: `url` must be a non-empty string".into());
            }
            Some(_) => return Err("traffic_annotate: `url` must be a string".into()),
        }
        for key in ["method", "path"] {
            match obj.get(key) {
                None | Some(Value::Null) => {}
                Some(Value::String(_)) => {}
                Some(_) => return Err(format!("traffic_annotate: `{key}` must be a string")),
            }
        }
        if !has_traffic_id && !has_url {
            return Err(
                "traffic_annotate: pass `traffic_id` for a captured traffic entry, or `url` \
(with optional `method`) to record a finding verified outside the traffic store"
                    .into(),
            );
        }
        parse_annotate_fields(obj, "traffic_annotate").map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(e) = self.validate_input(&input, ctx) {
            return Ok(ToolResult::error(e));
        }
        let Some(obj) = input.as_object() else {
            return Ok(ToolResult::error("traffic_annotate: input must be a JSON object"));
        };
        let fields = match parse_annotate_fields(obj, "traffic_annotate") {
            Ok(f) => f,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let pool = match pool_for(&self.pool, ctx) {
            Ok(pool) => pool,
            Err(err) => {
                return Ok(ToolResult::error(format!("traffic_annotate: {err}"))
                    .with_summary("traffic_annotate: pool unavailable"))
            }
        };
        let _ = pool_secrets(&pool);
        let caller_project = ctx_project(ctx);
        let caller_session = ctx_session(ctx);
        let (snapshot, new, poc_is_auto) = match obj.get("traffic_id").and_then(Value::as_u64) {
            Some(traffic_id) => {
                let Some(detail) = pool.traffic_store().get(traffic_id) else {
                    return Ok(ToolResult::error(format!(
                        "traffic entry {traffic_id} not found — omit traffic_id and pass url to \
record a finding verified outside the traffic store"
                    ))
                    .with_summary(format!("traffic_annotate → traffic #{traffic_id} not found")));
                };
                // Project/session ownership: callers may only annotate entries inside their
                // scope (mismatched entries look like "not found").
                if !entry_in_caller_scope(
                    detail.summary.project_id.as_deref(),
                    detail.summary.session_id.as_deref(),
                    caller_project.as_deref(),
                    caller_session.as_deref(),
                ) {
                    return Ok(ToolResult::error(format!(
                        "traffic entry {traffic_id} not found — omit traffic_id and pass url to \
record a finding verified outside the traffic store"
                    ))
                    .with_summary(format!("traffic_annotate → traffic #{traffic_id} not found")));
                }
                if let Some(caller) = caller_project.as_deref() {
                    for related_id in &fields.related_traffic_ids {
                        if let Some(related) = pool.traffic_store().get(*related_id) {
                            let related_project = related
                                .summary
                                .project_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|p| !p.is_empty());
                            if let Some(related_project) = related_project
                                && related_project != caller
                            {
                                return Ok(ToolResult::error(format!(
                                    "traffic_annotate: related traffic entry {related_id} belongs to another project and cannot be linked"
                                ))
                                .with_summary(format!(
                                    "traffic_annotate → related #{related_id} cross-project"
                                )));
                            }
                        }
                    }
                }
                let snapshot = TrafficSnapshot::from_detail(&detail);
                let auto_poc = repro_poc_from_detail(&detail);
                let poc_is_auto = fields.poc.is_none();
                let new = NewVuln {
                    traffic_id,
                    related_traffic_ids: fields.related_traffic_ids,
                    session_id: detail
                        .summary
                        .session_id
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| ctx.session_id.clone()),
                    project_id: caller_project
                        .clone()
                        .or_else(|| {
                            detail
                                .summary
                                .project_id
                                .clone()
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| ctx.project_id.clone()),
                    owner: detail
                        .summary
                        .owner
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| ctx.caller_id.clone()),
                    category: fields.category,
                    verdict: fields.verdict,
                    confidence: fields.confidence,
                    param: fields.param,
                    payload: fields.payload,
                    poc: fields.poc.or(Some(auto_poc)),
                    note: fields.note,
                    url: Some(detail.summary.url.clone()),
                    method: Some(detail.summary.method.clone()),
                    path: Some(detail.summary.path.clone()),
                    author: ctx
                        .caller_id
                        .clone()
                        .or_else(|| Some("main".to_string())),
                };
                (snapshot, new, poc_is_auto)
            }
            None => {
                let url = obj
                    .get("url")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let method = obj
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("GET")
                    .to_ascii_uppercase();
                let path = obj
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| path_from_url(&url));
                let traffic_id = manual_traffic_id_for_project(
                    caller_project.as_deref(),
                    &method,
                    &url,
                    &fields.category,
                    fields.param.as_deref(),
                );
                let snapshot = TrafficSnapshot {
                    url: Some(url.clone()),
                    method: Some(method.clone()),
                    path: Some(path.clone()),
                    session_id: ctx.session_id.clone(),
                    project_id: ctx.project_id.clone(),
                    owner: ctx.caller_id.clone(),
                };
                let auto_poc = manual_poc_for(&method, &url);
                let poc_is_auto = fields.poc.is_none();
                let new = NewVuln {
                    traffic_id,
                    related_traffic_ids: fields.related_traffic_ids,
                    session_id: ctx.session_id.clone(),
                    project_id: ctx.project_id.clone(),
                    owner: ctx.caller_id.clone(),
                    category: fields.category,
                    verdict: fields.verdict,
                    confidence: fields.confidence,
                    param: fields.param,
                    payload: fields.payload,
                    poc: fields.poc.or(Some(auto_poc)),
                    note: fields.note,
                    url: Some(url),
                    method: Some(method),
                    path: Some(path),
                    author: ctx
                        .caller_id
                        .clone()
                        .or_else(|| Some("main".to_string())),
                };
                (snapshot, new, poc_is_auto)
            }
        };
        if caller_project.is_none() {
            for related_id in &new.related_traffic_ids {
                if let Some(related) = pool.traffic_store().get(*related_id)
                    && !entry_in_caller_scope(
                        related.summary.project_id.as_deref(),
                        related.summary.session_id.as_deref(),
                        None,
                        caller_session.as_deref(),
                    )
                {
                    return Ok(ToolResult::error(format!(
                        "traffic_annotate: related traffic entry {related_id} belongs to another project and cannot be linked"
                    ))
                    .with_summary(format!(
                        "traffic_annotate → related #{related_id} cross-project"
                    )));
                }
            }
        }
        let record_result = if poc_is_auto {
            pool.vuln_store().add_or_update_auto_poc(new, snapshot)
        } else {
            pool.vuln_store().add_or_update(new, snapshot)
        };
        match record_result {
            Ok((record, updated)) => {
                let summary = format!(
                    "traffic_annotate → {} {} #{}",
                    record.category, record.verdict, record.id
                );
                let payload = json!({ "ok": true, "updated": updated, "vuln": &record });
                let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
                Ok(ToolResult::ok(text).with_summary(summary))
            }
            Err(e) => Ok(ToolResult::error(format!("traffic_annotate: {e}"))
                .with_summary("traffic_annotate → failed".to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserManagerConfig;
    use crate::browser::policy::BrowserPolicyConfig;
    use crate::tools::util::test_support::TempDir;
    use crate::traffic::replay::{execute_replay, parse_replay_input};
    use crate::traffic::{
        BodyEncoding, TrafficConfig, TrafficFilter, TrafficStore, base64_decode, base64_encode,
    };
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
    fn traffic_replay_risk_assessment_gates_non_safe_methods() {
        use crate::tools::risk::{RiskCategory, RiskLevel};
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        let tool = TrafficReplayTool::with_pool(Arc::clone(&pool));
        let dir = TempDir::new("replay-risk");
        let ctx = dir.ctx();
        let hit = |input: &Value| tool.risk_assessment(input, &ctx);
        // Safe methods are not gated (explicit, default, lowercase).
        assert_eq!(hit(&json!({"url": "https://a.test/", "method": "GET"})), None);
        assert_eq!(hit(&json!({"url": "https://a.test/", "method": "head"})), None);
        assert_eq!(hit(&json!({"url": "https://a.test/", "method": "OPTIONS"})), None);
        assert_eq!(hit(&json!({"url": "https://a.test/"})), None);
        // Non-safe methods are high risk and name the method + target.
        for method in ["POST", "PUT", "PATCH", "DELETE", "post", "TRACE"] {
            let h = hit(&json!({"url": "https://a.test/api", "method": method})).expect(method);
            assert_eq!(h.level, RiskLevel::High, "{method}");
            assert_eq!(h.category, RiskCategory::RemoteDestructive, "{method}");
            assert!(h.reason.contains(&method.to_ascii_uppercase()), "{method}: {}", h.reason);
            assert_eq!(h.target, "https://a.test/api");
        }
        // Batch replays resolve the batch method (default GET).
        assert_eq!(hit(&json!({"batch": {"base_url": "https://a.test/", "paths": ["/x"]}})), None);
        let batch = hit(&json!({"batch": {"base_url": "https://a.test/", "method": "PUT", "paths": ["/x"]}})).unwrap();
        assert!(batch.reason.contains("PUT"), "{}", batch.reason);
        assert_eq!(batch.target, "https://a.test/");
        // Replaying by id inherits the stored entry's method.
        store.handle_notification_tagged(&sample_notif("k", "https://a.test/del", "DELETE"), Some("s1"), Some("p1"));
        store.handle_notification_tagged(&sample_notif("k2", "https://a.test/get", "GET"), Some("s1"), Some("p1"));
        let rows = store.query(&TrafficFilter::default());
        let del_id = rows.iter().find(|r| r.method == "DELETE").map(|r| r.id).expect("DELETE row");
        let get_id = rows.iter().find(|r| r.method == "GET").map(|r| r.id).expect("GET row");
        let inherited = hit(&json!({"id": del_id})).expect("inherited DELETE is gated");
        assert!(inherited.reason.contains("DELETE"), "{}", inherited.reason);
        assert_eq!(inherited.target, format!("id:{del_id}"));
        assert_eq!(hit(&json!({"id": get_id})), None);

        // Permission-checker integration: in the default bypassPermissions mode, non-safe
        // replays are still intercepted by the dangerous-operation gate; GET stays allowed.
        use crate::permissions::{PermissionChecker, PermissionEvaluation, PermissionMode, PermissionSettings};
        let checker = PermissionChecker::with_risk_gate(
            PermissionMode::BypassPermissions,
            &PermissionSettings::default(),
            Some(crate::tools::risk::RiskGateSettings::default()),
        );
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let input = json!({"url": "https://a.test/api", "method": method});
            match checker.evaluate_request(&tool, &input, &ctx) {
                PermissionEvaluation::Ask(req) => {
                    assert!(req.reason.contains("危险操作"), "{method}: {}", req.reason);
                    assert!(req.reason.contains(method), "{method}: {}", req.reason);
                }
                other => panic!("{method} replay must be asked even in bypass mode, got {other:?}"),
            }
        }
        assert_eq!(
            checker.evaluate_request(&tool, &json!({"url": "https://a.test/api", "method": "GET"}), &ctx),
            PermissionEvaluation::Allow
        );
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

        // WHATWG URL normalization: a backslash terminates the authority, so this targets
        // 127.0.0.1 even though the naive parser sees host example.com.
        let res3 = r.call(json!({"url": "http://127.0.0.1\\@example.com/"}), &ctx).await.unwrap();
        assert!(res3.is_error && res3.content.contains("403"), "{}", res3.content);
        assert!(res3.content.contains("blocked by policy"), "{}", res3.content);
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
        assert_eq!(entries[0].body_bytes, 16, "decoded replay response body length");
        assert_eq!(entries[0].wire_bytes, 16, "no CDP wire info -> body_bytes");
        assert_eq!(entries[0].size, 16);

        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv).await;
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    /// Spawn a local one-shot HTTP server capturing the first `expected` requests (head text,
    /// raw body bytes) and replying `200 OK` with body `replayed-ok-body`.
    async fn spawn_capture_server(
        expected: usize,
    ) -> (u16, tokio::sync::oneshot::Receiver<Vec<(String, Vec<u8>)>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut captured: Vec<(String, Vec<u8>)> = Vec::new();
            for _ in 0..expected {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) => break None,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                                break Some(pos + 4);
                            }
                        }
                        Err(_) => break None,
                    }
                };
                let Some(he) = header_end else { continue };
                let head = String::from_utf8_lossy(&buf[..he]).into_owned();
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < he + content_length {
                    match stream.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => break,
                    }
                }
                let body = buf[he..buf.len().min(he + content_length)].to_vec();
                captured.push((head, body));
                let resp_body = b"replayed-ok-body";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let mut out = resp.into_bytes();
                out.extend_from_slice(resp_body);
                let _ = stream.write_all(&out).await;
                let _ = stream.shutdown().await;
            }
            let _ = tx.send(captured);
        });
        (port, rx)
    }

    #[tokio::test]
    async fn traffic_get_paginates_bodies_reports_meta_and_body_unavailable() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        let big: String = (0..9000u32)
            .map(|i| (b'a' + (i % 26) as u8) as char)
            .collect();
        store.handle_notification(&json!({
            "key": "big", "phase": "request",
            "request": {"method": "GET", "url": "http://big.test/", "headers": {}, "timestamp_ms": 1}
        }));
        store.handle_notification(&json!({
            "key": "big", "phase": "response",
            "response": {
                "status": 200, "body": big, "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": 0, "mime": "text/plain",
                "headers": {"Content-Type": "text/plain"}
            }
        }));
        let raw: Vec<u8> = (0..10_240u32).map(|i| (i % 256) as u8).collect();
        let b64 = base64_encode(&raw);
        store.handle_notification(&json!({
            "key": "bin", "phase": "request",
            "request": {"method": "GET", "url": "http://bin.test/", "headers": {}, "timestamp_ms": 2}
        }));
        store.handle_notification(&json!({
            "key": "bin", "phase": "response",
            "response": {
                "status": 200, "body": b64, "body_encoding": "base64", "body_bytes": raw.len(),
                "body_truncated": false, "encoded_data_length": 10_240,
                "mime": "application/octet-stream",
                "headers": {"Content-Type": "application/octet-stream"}
            }
        }));
        let text_b64 = base64_encode("你好, world".as_bytes());
        store.handle_notification(&json!({
            "key": "small", "phase": "request",
            "request": {
                "method": "POST", "url": "http://small.test/", "headers": {"Content-Type": "text/plain"},
                "body": text_b64, "body_encoding": "base64", "body_unavailable": false, "timestamp_ms": 3
            }
        }));
        store.handle_notification(&json!({
            "key": "small", "phase": "response",
            "response": {
                "status": 200, "body": "small body", "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": 11, "mime": "text/plain", "headers": {}
            }
        }));
        store.handle_notification(&json!({
            "key": "unavail", "phase": "request",
            "request": {
                "method": "POST", "url": "http://unavail.test/", "headers": {},
                "body": null, "body_unavailable": true, "body_truncated": false, "timestamp_ms": 4
            }
        }));
        store.handle_notification(&json!({
            "key": "partial", "phase": "request",
            "request": {
                "method": "POST", "url": "http://partial.test/upload",
                "headers": {
                    "Content-Type": "multipart/form-data; boundary=x",
                    "Content-Length": "244"
                },
                "body": base64_encode(b"partial-body"), "body_encoding": "base64",
                "body_partial": true, "body_truncated": false, "timestamp_ms": 5
            }
        }));

        let dir = TempDir::new("traffic-get-paging");
        let ctx = dir.ctx();
        let g = TrafficGetTool::with_pool(pool);

        // Big text body: default limit 8192, truncated, paginatable.
        let res = g.call(json!({"id": 1}), &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["id"], 1);
        assert_eq!(v["size"], 9000);
        assert_eq!(v["body_bytes"], 9000);
        assert_eq!(v["wire_bytes"], 9000);
        assert_eq!(v["response"]["body_encoding"], "text");
        assert_eq!(v["response"]["body_offset"], 0);
        assert_eq!(v["response"]["body_limit"], 8192);
        assert_eq!(v["response"]["body_total_bytes"], 9000);
        assert_eq!(v["response"]["body_unavailable"], false);
        assert_eq!(
            v["response"]["body_truncated"], false,
            "pagination is not capture truncation"
        );
        assert_eq!(v["response"]["next_body_offset"], 8192);
        let first = v["response"]["body"].as_str().unwrap().to_string();
        assert_eq!(first.len(), 8192);
        assert_eq!(first.as_str(), &big[..8192]);
        let hint = v["response"]["body_hint"].as_str().unwrap();
        assert!(hint.contains("body_offset=8192") && hint.contains("body_limit=8192"), "{hint}");
        let top_hint = v["body_hint"].as_str().unwrap();
        assert!(top_hint.contains("body_offset=8192"), "{top_hint}");

        // Second page yields the remaining bytes and no next offset.
        let res2 = g.call(json!({"id": 1, "body_offset": 8192}), &ctx).await.unwrap();
        let v2: Value = serde_json::from_str(&res2.content).unwrap();
        let second = v2["response"]["body"].as_str().unwrap();
        assert_eq!(second.len(), 808);
        assert_eq!(format!("{first}{second}"), big);
        assert_eq!(v2["response"]["next_body_offset"], Value::Null);
        assert_eq!(v2["response"]["body_offset"], 8192);

        // Limit is clamped to 65536; whole body fits in one page.
        let res_clamp = g.call(json!({"id": 1, "body_limit": 100_000}), &ctx).await.unwrap();
        let vc: Value = serde_json::from_str(&res_clamp.content).unwrap();
        assert_eq!(vc["response"]["body_limit"], 65536);
        assert_eq!(vc["response"]["body"].as_str().unwrap().len(), 9000);
        assert_eq!(vc["response"]["body_truncated"], false);
        assert_eq!(vc["response"]["next_body_offset"], Value::Null);

        // Big binary base64 body: decode-slice-reencode across pages.
        let res = g.call(json!({"id": 2}), &ctx).await.unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["response"]["body_encoding"], "base64");
        assert_eq!(v["response"]["body_total_bytes"], 10_240);
        assert_eq!(v["response"]["body_truncated"], false);
        assert_eq!(v["response"]["next_body_offset"], 8192);
        assert_eq!(v["body_bytes"], 10_240);
        assert_eq!(v["wire_bytes"], 10_240);
        assert_eq!(v["size"], 10_240);
        let page1 = base64_decode(v["response"]["body"].as_str().unwrap()).unwrap();
        assert_eq!(page1, raw[..8192]);

        let res2 = g.call(json!({"id": 2, "body_offset": 8192}), &ctx).await.unwrap();
        let v2: Value = serde_json::from_str(&res2.content).unwrap();
        assert_eq!(v2["response"]["body_encoding"], "base64");
        assert_eq!(v2["response"]["next_body_offset"], Value::Null);
        let page2 = base64_decode(v2["response"]["body"].as_str().unwrap()).unwrap();
        assert_eq!(page2, raw[8192..]);

        // Small body untouched; base64 text body decoded to text; summary sizes.
        let res = g.call(json!({"id": 3}), &ctx).await.unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["size"], 11);
        assert_eq!(v["body_bytes"], 10);
        assert_eq!(v["wire_bytes"], 11);
        assert_eq!(v["response"]["body"], "small body");
        assert_eq!(v["response"]["body_encoding"], "text");
        assert_eq!(v["response"]["body_truncated"], false);
        assert_eq!(v["response"]["body_total_bytes"], 10);
        assert_eq!(v["response"]["next_body_offset"], Value::Null);
        assert_eq!(v["response"]["body_hint"], Value::Null);
        assert_eq!(v["request"]["body_encoding"], "text");
        assert_eq!(v["request"]["body"], "你好, world");
        assert_eq!(v["request"]["body_truncated"], false);
        assert_eq!(v["request"]["body_unavailable"], false);
        assert_eq!(v["request"]["body_partial"], false);
        assert_eq!(v["response"]["body_partial"], false);

        // body_unavailable surfaced for request with no body.
        let res = g.call(json!({"id": 4}), &ctx).await.unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["request"]["body"], Value::Null);
        assert_eq!(v["request"]["body_unavailable"], true);
        assert_eq!(v["request"]["body_total_bytes"], 0);
        assert!(
            v["request"]["body_hint"].as_str().unwrap().contains("unavailable"),
            "{}",
            v["request"]
        );

        // body_partial surfaced with an incomplete-body replay warning.
        let res = g.call(json!({"id": 5}), &ctx).await.unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["request"]["body_partial"], true);
        assert_eq!(v["request"]["body_total_bytes"], 12);
        let req_hint = v["request"]["body_hint"].as_str().unwrap();
        assert!(req_hint.contains("incomplete") && req_hint.contains("multipart"), "{req_hint}");
        assert!(req_hint.contains("explicit `body`"), "{req_hint}");
        assert!(v["body_hint"].as_str().unwrap().contains("incomplete"), "{}", v["body_hint"]);

        // Capture-truncated bodies keep `body_truncated: true` even on a full page.
        store.handle_notification(&json!({
            "key": "captrunc", "phase": "response",
            "response": {
                "status": 200, "body": "abcdef", "body_encoding": "text",
                "body_truncated": true, "encoded_data_length": 10,
                "mime": "text/plain", "headers": {}
            }
        }));
        let res_trunc = g.call(json!({"id": 6, "body_limit": 65536}), &ctx).await.unwrap();
        let vt: Value = serde_json::from_str(&res_trunc.content).unwrap();
        assert_eq!(vt["response"]["body"], "abcdef");
        assert_eq!(vt["response"]["body_truncated"], true, "capture truncation flag preserved");
        assert_eq!(vt["response"]["next_body_offset"], Value::Null);

        // `which` selects a single side and omits the other body.
        let res = g.call(json!({"id": 2, "which": "response"}), &ctx).await.unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["which"], "response");
        assert_eq!(v["request"]["body"], Value::Null);
        assert!(v["request"]["body_hint"].as_str().unwrap().contains("omitted"));
        assert_eq!(v["response"]["body_encoding"], "base64");

        // Validation.
        assert!(g.validate_input(&json!({"id": 1, "body_offset": "x"}), &ctx).is_err());
        assert!(g.validate_input(&json!({"id": 1, "which": "bogus"}), &ctx).is_err());
        assert!(g.validate_input(&json!({"id": 1, "which": "request", "body_limit": 16}), &ctx).is_ok());
        // body_limit is clamped to 1..=65536 (0 -> 1 byte).
        let res0 = g.call(json!({"id": 3, "body_limit": 0}), &ctx).await.unwrap();
        let v0: Value = serde_json::from_str(&res0.content).unwrap();
        assert_eq!(v0["response"]["body_limit"], 1);
        assert_eq!(v0["response"]["body"].as_str().unwrap().len(), 1);
        assert_eq!(v0["response"]["next_body_offset"], 1);
    }

    #[tokio::test]
    async fn traffic_get_text_pagination_respects_utf8_boundaries() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        let body = "你好世界";
        store.handle_notification(&json!({
            "key": "u1", "phase": "request",
            "request": {"method": "GET", "url": "http://u.test/", "headers": {}, "timestamp_ms": 1}
        }));
        store.handle_notification(&json!({
            "key": "u1", "phase": "response",
            "response": {
                "status": 200, "body": body, "body_encoding": "text", "body_truncated": false,
                "mime": "text/plain", "headers": {"Content-Type": "text/plain"}
            }
        }));
        let dir = TempDir::new("traffic-get-utf8");
        let ctx = dir.ctx();
        let g = TrafficGetTool::with_pool(pool);
        let mut collected = String::new();
        let mut offset: u64 = 0;
        for _ in 0..8 {
            let res = g
                .call(json!({"id": 1, "body_offset": offset, "body_limit": 4}), &ctx)
                .await
                .unwrap();
            let v: Value = serde_json::from_str(&res.content).unwrap();
            let slice = v["response"]["body"].as_str().unwrap().to_string();
            assert!(!slice.is_empty());
            assert_eq!(slice.chars().count(), 1, "limit 4 never splits a 3-byte char: {slice}");
            assert_eq!(v["response"]["body_total_bytes"], 12);
            collected.push_str(&slice);
            match v["response"]["next_body_offset"].as_u64() {
                Some(next) => offset = next,
                None => {
                    assert_eq!(v["response"]["body_truncated"], false);
                    break;
                }
            }
        }
        assert_eq!(collected, body);
        // An unaligned request offset is reported as the actual aligned start of the returned
        // bytes (not the requested offset).
        let res = g
            .call(json!({"id": 1, "body_offset": 1, "body_limit": 6}), &ctx)
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["response"]["body"], "好");
        assert_eq!(v["response"]["body_offset"], 3, "aligned start byte offset");
        assert_eq!(v["response"]["next_body_offset"], 6);
        assert_eq!(v["response"]["body_truncated"], false);
    }

    #[test]
    fn base64_request_without_body_bytes_summary_uses_decoded_length() {
        let store = TrafficStore::new(TrafficConfig::default());
        let raw = vec![0u8, 1, 2, 3, 4, 5, 6, 7, 8];
        store.handle_notification(&json!({
            "key": "b64only", "phase": "request",
            "request": {
                "method": "POST", "url": "http://x.test/", "headers": {},
                "body": base64_encode(&raw), "body_encoding": "base64",
                "body_truncated": false, "timestamp_ms": 1
            }
        }));
        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].body_bytes, raw.len() as u64);
        assert_eq!(rows[0].wire_bytes, raw.len() as u64);
        assert_eq!(rows[0].size, raw.len() as u64);
        let detail = store.get(rows[0].id).unwrap();
        let req = detail.request.unwrap();
        assert_eq!(req.body_encoding, BodyEncoding::Base64);
        assert_eq!(base64_decode(req.body.as_deref().unwrap()).unwrap(), raw);
    }

    #[tokio::test]
    async fn replay_multipart_base64_preserves_raw_bytes_and_boundary() {
        let (port, rx) = spawn_capture_server(1).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let boundary = "----oxsyBoundary7MA4YWxkTrZu0gW";
        let mut raw = Vec::new();
        raw.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n"
            )
            .as_bytes(),
        );
        raw.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        raw.extend_from_slice(&[0x00, 0x01, 0x02, 0xff, 0xfe, b'\r', b'\n']);
        raw.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let b64 = base64_encode(&raw);
        let url = format!("http://127.0.0.1:{port}/upload");
        store.handle_notification(&json!({
            "key": "mp1", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {
                    "Content-Type": format!("multipart/form-data; boundary={boundary}"),
                    "Content-Length": raw.len().to_string()
                },
                "body": b64, "body_encoding": "base64", "body_bytes": raw.len(),
                "body_truncated": false, "body_unavailable": false, "timestamp_ms": 10
            }
        }));
        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].body_bytes, raw.len() as u64);
        assert_eq!(rows[0].wire_bytes, raw.len() as u64);
        assert_eq!(rows[0].size, raw.len() as u64);
        let orig = store.get(rows[0].id).unwrap();
        let orig_req = orig.request.unwrap();
        assert_eq!(orig_req.body_encoding, BodyEncoding::Base64);
        assert_eq!(base64_decode(orig_req.body.as_deref().unwrap()).unwrap(), raw);

        let input = parse_replay_input(&json!({"id": 1})).unwrap();
        let ok = execute_replay(&pool, &input, &ReplayCaller::default()).await.unwrap();
        assert_eq!(ok.replayed_from, Some(1));
        assert_eq!(ok.entry_id, 2);
        let captured = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].1, raw, "raw multipart bytes forwarded unchanged");
        let head = &captured[0].0;
        assert!(
            head.contains(&format!("multipart/form-data; boundary={boundary}")),
            "boundary preserved: {head}"
        );
        let head_lower = head.to_ascii_lowercase();
        assert!(
            head_lower.contains(&format!("content-length: {}", raw.len())),
            "content-length matches raw bytes: {head}"
        );
        assert_eq!(
            head_lower.matches("content-length:").count(),
            1,
            "content-length not duplicated: {head}"
        );

        // Replayed entry summary + recorded request body.
        let rows2 = store.query(&TrafficFilter::default());
        let rep = rows2.iter().find(|s| s.id == 2).unwrap();
        assert_eq!(rep.source, "repeater");
        assert_eq!(rep.body_bytes, "replayed-ok-body".len() as u64);
        assert_eq!(rep.wire_bytes, "replayed-ok-body".len() as u64);
        assert_eq!(rep.size, "replayed-ok-body".len() as u64);
        let d2 = store.get(2).unwrap();
        let req2 = d2.request.unwrap();
        assert_eq!(req2.body_encoding, BodyEncoding::Base64);
        assert_eq!(base64_decode(req2.body.as_deref().unwrap()).unwrap(), raw);
    }

    #[tokio::test]
    async fn replay_rejects_unavailable_and_truncated_inherited_bodies_unless_overridden() {
        let (port, rx) = spawn_capture_server(3).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let url = format!("http://127.0.0.1:{port}/post");
        store.handle_notification(&json!({
            "key": "un1", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {"Content-Type": "text/plain", "Content-Length": "5"},
                "body": null, "body_unavailable": true, "body_truncated": false, "timestamp_ms": 20
            }
        }));
        store.handle_notification(&json!({
            "key": "tr1", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {"Content-Type": "text/plain"},
                "body": "abc", "body_encoding": "text", "body_truncated": true, "timestamp_ms": 21
            }
        }));

        // Inheriting an unavailable body is rejected with a clear message.
        let err = execute_replay(&pool, &parse_replay_input(&json!({"id": 1})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert!(
            err.message.contains("unavailable") && err.message.contains("body"),
            "{}",
            err.message
        );
        // Explicit `body: null` (Some(None)) is an intentional override -> allowed.
        let input = parse_replay_input(&json!({"id": 1, "body": null})).unwrap();
        let ok_null = execute_replay(&pool, &input, &ReplayCaller::default()).await.unwrap();
        assert_eq!(ok_null.replayed_from, Some(1));

        // Inheriting a truncated body is rejected unless explicit body is provided.
        let err = execute_replay(&pool, &parse_replay_input(&json!({"id": 2})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert!(
            err.message.contains("truncated") && err.message.contains("body"),
            "{}",
            err.message
        );
        // Explicit body override for the unavailable entry succeeds and fixes Content-Length.
        let input = parse_replay_input(&json!({"id": 1, "body": "hello!"})).unwrap();
        let ok_override = execute_replay(&pool, &input, &ReplayCaller::default()).await.unwrap();
        assert_eq!(ok_override.replayed_from, Some(1));
        // Explicit body override for the truncated entry succeeds.
        let input = parse_replay_input(&json!({"id": 2, "body": "fixed"})).unwrap();
        let ok_fixed = execute_replay(&pool, &input, &ReplayCaller::default()).await.unwrap();
        assert_eq!(ok_fixed.replayed_from, Some(2));

        let captured = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured.len(), 3);
        // 1st: explicit null -> empty body.
        assert!(captured[0].1.is_empty(), "{:?}", captured[0]);
        // 2nd: explicit override body.
        assert_eq!(captured[1].1.as_slice(), b"hello!");
        let head1 = captured[1].0.to_ascii_lowercase();
        assert!(head1.contains("content-type: text/plain"), "{}", captured[1].0);
        assert!(head1.contains("content-length: 6"), "{}", captured[1].0);
        assert_eq!(head1.matches("content-length:").count(), 1, "{}", captured[1].0);
        // 3rd: explicit override for truncated entry.
        assert_eq!(captured[2].1.as_slice(), b"fixed");
        assert!(captured[2].0.to_ascii_lowercase().contains("content-length: 5"));
    }

    #[tokio::test]
    async fn replay_rejects_partial_and_content_length_mismatched_inherited_bodies() {
        let (port, rx) = spawn_capture_server(4).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let url = format!("http://127.0.0.1:{port}/upload");

        // 1) body_partial flag set -> 400 even when Content-Length matches the captured bytes.
        store.handle_notification(&json!({
            "key": "p1", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {
                    "Content-Type": "multipart/form-data; boundary=b",
                    "Content-Length": "5"
                },
                "body": "hello", "body_encoding": "text", "body_bytes": 5,
                "body_truncated": false, "body_unavailable": false, "body_partial": true,
                "timestamp_ms": 1
            }
        }));
        let err = execute_replay(&pool, &parse_replay_input(&json!({"id": 1})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert!(err.message.contains("incomplete") && err.message.contains("multipart"), "{}", err.message);
        assert!(
            err.message.contains("cannot replay unchanged") && err.message.contains("explicit `body`"),
            "{}",
            err.message
        );

        // 2) Old pre-flag record: 202 captured bytes vs Content-Length 244 -> 400.
        let captured_202 = vec![b'x'; 202];
        store.handle_notification(&json!({
            "key": "old1467", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {
                    "Content-Type": "multipart/form-data; boundary=b",
                    "Content-Length": "244"
                },
                "body": base64_encode(&captured_202), "body_encoding": "base64", "body_bytes": 202,
                "body_truncated": false, "timestamp_ms": 2
            }
        }));
        let err = execute_replay(&pool, &parse_replay_input(&json!({"id": 2})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert!(err.message.contains("captured 202 bytes"), "{}", err.message);
        assert!(err.message.contains("Content-Length is 244"), "{}", err.message);
        assert!(err.message.contains("explicit `body`"), "{}", err.message);

        // 3) Missing captured body with positive Content-Length -> 400.
        store.handle_notification(&json!({
            "key": "nobody", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {"Content-Length": "10"},
                "body": null, "body_truncated": false, "timestamp_ms": 3
            }
        }));
        let err = execute_replay(&pool, &parse_replay_input(&json!({"id": 3})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap_err();
        assert_eq!(err.status, 400);
        assert!(
            err.message.contains("captured 0 bytes") && err.message.contains("Content-Length is 10"),
            "{}",
            err.message
        );

        // 4) Matching Content-Length (decoded base64 length) replays unchanged.
        store.handle_notification(&json!({
            "key": "ok", "phase": "request",
            "request": {
                "method": "POST", "url": url,
                "headers": {
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "3"
                },
                "body": base64_encode(b"abc"), "body_encoding": "base64", "body_bytes": 3,
                "body_truncated": false, "body_partial": false, "timestamp_ms": 4
            }
        }));
        // 5) GET with no body and no Content-Length (seeded before any replays so ids are stable).
        store.handle_notification(&json!({
            "key": "get", "phase": "request",
            "request": {
                "method": "GET", "url": url, "headers": {},
                "body": null, "timestamp_ms": 5
            }
        }));
        let ok = execute_replay(&pool, &parse_replay_input(&json!({"id": 4})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap();
        assert_eq!(ok.replayed_from, Some(4));

        // 5) Explicit body override on the partial entry is allowed (stale CL 5 dropped).
        let ok_partial = execute_replay(
            &pool,
            &parse_replay_input(&json!({"id": 1, "body": "override!"})).unwrap(),
            &ReplayCaller::default(),
        )
        .await
        .unwrap();
        assert_eq!(ok_partial.replayed_from, Some(1));

        // 6) Explicit body override on the old mismatched entry is allowed.
        let ok_old = execute_replay(
            &pool,
            &parse_replay_input(&json!({"id": 2, "body": "fixed"})).unwrap(),
            &ReplayCaller::default(),
        )
        .await
        .unwrap();
        assert_eq!(ok_old.replayed_from, Some(2));

        // 7) GET with no body and no Content-Length is unaffected.
        let ok_get = execute_replay(&pool, &parse_replay_input(&json!({"id": 5})).unwrap(), &ReplayCaller::default())
            .await
            .unwrap();
        assert_eq!(ok_get.replayed_from, Some(5));

        let captured = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured.len(), 4);
        // Matching base64 Content-Length: raw bytes forwarded with the original header.
        assert_eq!(captured[0].1, b"abc");
        assert!(
            captured[0].0.to_ascii_lowercase().contains("content-length: 3"),
            "{}",
            captured[0].0
        );
        // Override body on the partial entry: stale CL 5 replaced by the override length 9.
        assert_eq!(captured[1].1, b"override!");
        let head1 = captured[1].0.to_ascii_lowercase();
        assert_eq!(head1.matches("content-length:").count(), 1, "{}", captured[1].0);
        assert!(head1.contains("content-length: 9"), "{}", captured[1].0);
        // Override body on the old mismatched entry: stale CL 244 replaced by 5.
        assert_eq!(captured[2].1, b"fixed");
        let head2 = captured[2].0.to_ascii_lowercase();
        assert_eq!(head2.matches("content-length:").count(), 1, "{}", captured[2].0);
        assert!(head2.contains("content-length: 5"), "{}", captured[2].0);
        // GET replay has no body.
        assert!(captured[3].1.is_empty(), "captured: {:?}", captured);
    }

    #[tokio::test]
    async fn replay_tool_url_only_replay_uses_callers_session_id() {
        let (port, _rx) = spawn_capture_server(2).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let url = format!("http://127.0.0.1:{port}/session");
        let dir = TempDir::new("traffic-replay-session");
        let mut ctx = dir.ctx();
        ctx.session_id = Some("agent-session-42".into());
        ctx.caller_id = Some("main".into());
        ctx.project_id = Some("proj-replay".into());
        let tool = TrafficReplayTool::with_pool(pool);

        // URL-only replay inherits the calling agent's session id.
        let res = tool.call(json!({"url": url, "method": "GET"}), &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        // A model-supplied session_id cannot override the caller context session.
        let res2 = tool
            .call(json!({"url": url, "method": "GET", "session_id": "explicit-sess"}), &ctx)
            .await
            .unwrap();
        assert!(!res2.is_error, "{}", res2.content);

        let rows = store.query(&TrafficFilter::default());
        assert_eq!(rows.len(), 2);
        let row = |id: u64| rows.iter().find(|r| r.id == id).unwrap();
        assert_eq!(row(1).session_id.as_deref(), Some("agent-session-42"));
        assert_eq!(
            row(2).session_id.as_deref(),
            Some("agent-session-42"),
            "caller session_id is not overridable by model input"
        );
        // Replay entries carry the calling agent's project (no explicit project input).
        assert_eq!(row(1).project_id.as_deref(), Some("proj-replay"));
        assert_eq!(row(2).project_id.as_deref(), Some("proj-replay"));
    }

    #[test]
    fn annotate_and_replay_annotate_metadata_validation() {
        let a = TrafficAnnotateTool::new();
        assert_eq!(a.name(), "traffic_annotate");
        assert!(!a.is_read_only(&json!({})));
        assert!(!a.is_concurrency_safe(&json!({})));
        assert!(!a.should_defer());
        let schema = a.input_schema();
        assert_eq!(schema["required"], json!(["category", "verdict"]));
        assert!(schema["properties"].get("url").is_some());
        assert!(schema["properties"].get("method").is_some());
        assert!(schema["properties"].get("path").is_some());
        assert_eq!(schema["properties"]["category"]["enum"].as_array().unwrap().len(), 11);
        assert_eq!(
            schema["properties"]["verdict"]["enum"],
            json!(["confirmed", "suspected", "not_vulnerable", "skipped"])
        );
        assert_eq!(schema["properties"]["confidence"]["enum"], json!(["low", "medium", "high"]));

        let dir = TempDir::new("annotate-validate");
        let ctx = dir.ctx();
        let ok = json!({"traffic_id": 1, "category": "sqli", "verdict": "confirmed"});
        assert!(a.validate_input(&ok, &ctx).is_ok());
        let ok_url = json!({"url": "https://a.test/x", "method": "post", "category": "sqli", "verdict": "suspected"});
        assert!(a.validate_input(&ok_url, &ctx).is_ok());
        for bad in [
            json!({}),
            json!({"category": "sqli", "verdict": "confirmed"}),
            json!({"url": "   ", "category": "sqli", "verdict": "confirmed"}),
            json!({"url": 5, "category": "sqli", "verdict": "confirmed"}),
            json!({"url": "https://a.test/x", "method": 5, "category": "sqli", "verdict": "confirmed"}),
            json!({"url": "https://a.test/x", "path": 5, "category": "sqli", "verdict": "confirmed"}),
            json!({"traffic_id": "1", "category": "sqli", "verdict": "confirmed"}),
            json!({"traffic_id": -1, "url": "https://a.test/x", "category": "sqli", "verdict": "confirmed"}),
            json!({"traffic_id": 1, "category": "nope", "verdict": "confirmed"}),
            json!({"traffic_id": 1, "category": "sqli", "verdict": "nope"}),
            json!({"traffic_id": 1, "category": "sqli", "verdict": "confirmed", "confidence": "x"}),
            json!({"traffic_id": 1, "category": "sqli", "verdict": "confirmed", "related_traffic_ids": "x"}),
            json!({"traffic_id": 1, "category": "sqli", "verdict": "confirmed", "note": 5}),
        ] {
            assert!(a.validate_input(&bad, &ctx).is_err(), "{bad}");
        }

        let r = TrafficReplayTool::new();
        let schema = r.input_schema();
        assert_eq!(schema["properties"]["annotate_target"]["enum"], json!(["original", "replay", "both"]));
        assert_eq!(schema["properties"]["annotate"]["required"], json!(["category", "verdict"]));
        assert!(r.validate_input(&json!({"url": "http://example.com/", "annotate": {"category": "xss", "verdict": "suspected"}}), &ctx).is_ok());
        assert!(r.validate_input(&json!({"url": "http://example.com/", "annotate": {"category": "bogus", "verdict": "suspected"}}), &ctx).is_err());
        assert!(r.validate_input(&json!({"url": "http://example.com/", "annotate": {"category": "xss", "verdict": "bogus"}}), &ctx).is_err());
        assert!(r.validate_input(&json!({"url": "http://example.com/", "annotate_target": "nowhere"}), &ctx).is_err());
        assert!(r.validate_input(&json!({"id": 1, "annotate": "nope"}), &ctx).is_err());
    }

    #[tokio::test]
    async fn annotate_tool_records_snapshot_upserts_and_reports_missing_traffic() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        store.handle_notification_for_project(
            &json!({
                "key": "a1", "phase": "request", "owner": "main",
                "request": {
                    "method": "POST", "url": "https://target.test/api/login?x=1",
                    "headers": {}, "timestamp_ms": 1
                }
            }),
            Some("sess-9"),
            Some("inst"),
            Some("proj-ctx"),
        );
        store.handle_notification(&json!({
            "key": "a1", "phase": "response",
            "response": {
                "status": 200, "status_text": "OK", "mime": "text/plain", "headers": {},
                "body": "ok", "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": 2
            }
        }));
        let id = store.query(&TrafficFilter::default())[0].id;
        // Untagged session/owner Fields so session/owner fall back to the tool context.
        store.handle_notification_for_project(
            &json!({
                "key": "a2", "phase": "request",
                "request": {"method": "GET", "url": "http://plain.test/x", "headers": {}, "timestamp_ms": 2}
            }),
            None,
            None,
            Some("proj-ctx"),
        );
        let plain_id = store.query(&TrafficFilter::default())[0].id;

        let dir = TempDir::new("annotate-tool");
        let mut ctx = dir.ctx();
        ctx.caller_id = Some("subagent-7".into());
        ctx.session_id = Some("ctx-sess".into());
        ctx.project_id = Some("proj-ctx".into());
        let tool = TrafficAnnotateTool::with_pool(pool.clone());

        let res = tool
            .call(
                json!({
                    "traffic_id": id,
                    "category": "sqli",
                    "verdict": "suspected",
                    "confidence": "low",
                    "param": "user",
                    "payload": "' OR 1=1--",
                    "note": "first look",
                    "related_traffic_ids": [99, id]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert_eq!(res.summary.as_deref(), Some("traffic_annotate → sqli suspected #1"));
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["updated"], false);
        let vuln = &v["vuln"];
        assert_eq!(vuln["id"], 1);
        assert_eq!(vuln["traffic_id"], id);
        assert_eq!(vuln["category_label"], "SQL 注入");
        assert_eq!(vuln["url"], "https://target.test/api/login?x=1");
        assert_eq!(vuln["method"], "POST");
        assert_eq!(vuln["path"], "/api/login?x=1");
        assert_eq!(vuln["session_id"], "sess-9");
        assert_eq!(vuln["owner"], "main");
        assert_eq!(vuln["author"], "subagent-7");
        assert_eq!(vuln["related_traffic_ids"], json!([99]));
        // Untagged traffic inherits the calling agent's project.
        assert_eq!(vuln["project_id"], "proj-ctx");
        // A reproducible PoC is always stored: a raw HTTP/1.1 request packet is auto-generated
        // from the captured request so it can be pasted straight into Burp Repeater / Yakit.
        let poc = vuln["poc"].as_str().expect("auto-generated PoC");
        assert!(poc.starts_with("POST /api/login?x=1 HTTP/1.1\r\n"), "{poc:?}");
        assert!(poc.contains("\r\nHost: target.test\r\n"), "{poc:?}");
        assert!(poc.contains("\r\n\r\n"), "{poc:?}");

        // Upsert same traffic + category -> update, preserve id and untouched fields.
        let res2 = tool
            .call(
                json!({
                    "traffic_id": id, "category": "sqli", "verdict": "confirmed",
                    "note": "proven by error", "related_traffic_ids": [100]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res2.is_error, "{}", res2.content);
        let v2: Value = serde_json::from_str(&res2.content).unwrap();
        assert_eq!(v2["updated"], true);
        assert_eq!(v2["vuln"]["id"], 1);
        assert_eq!(v2["vuln"]["verdict"], "confirmed");
        assert_eq!(v2["vuln"]["note"], "proven by error");
        assert_eq!(v2["vuln"]["param"], "user");
        assert_eq!(v2["vuln"]["related_traffic_ids"], json!([99, 100]));
        assert_eq!(v2["vuln"]["poc"], poc, "auto PoC must not overwrite the stored PoC");

        // Untagged traffic: session_id / owner fall back to ctx, author = caller or main.
        let res3 = tool
            .call(json!({"traffic_id": plain_id, "category": "xss", "verdict": "not_vulnerable"}), &ctx)
            .await
            .unwrap();
        assert!(!res3.is_error, "{}", res3.content);
        let v3: Value = serde_json::from_str(&res3.content).unwrap();
        assert_eq!(v3["vuln"]["session_id"], "ctx-sess");
        assert_eq!(v3["vuln"]["owner"], "subagent-7");
        assert_eq!(v3["vuln"]["author"], "subagent-7");
        let mut bare_ctx = dir.ctx();
        bare_ctx.session_id = None;
        // BUG-27: a caller without project_id cannot annotate an entry owned by `proj-ctx`.
        let denied_cross = tool
            .call(json!({"traffic_id": plain_id, "category": "ssrf", "verdict": "skipped"}), &bare_ctx)
            .await
            .unwrap();
        assert!(denied_cross.is_error && denied_cross.content.contains("not found"), "{}", denied_cross.content);
        // Different category on an unattributed entry with no ctx caller/session keeps nulls.
        let untagged_id = {
            let mut found = None;
            for s in store.query(&TrafficFilter::default()) {
                if s.project_id.is_none() {
                    found = Some(s.id);
                    break;
                }
            }
            found
        };
        let untagged_id = match untagged_id {
            Some(id) => id,
            None => {
                store.handle_notification(&json!({
                    "key": "bare-untagged", "phase": "request",
                    "request": {"method": "GET", "url": "http://untagged.test/x", "headers": {}, "timestamp_ms": 3}
                }));
                store.query(&TrafficFilter::default()).into_iter().find(|s| s.key == "bare-untagged").unwrap().id
            }
        };
        let res4 = tool
            .call(json!({"traffic_id": untagged_id, "category": "ssrf", "verdict": "skipped"}), &bare_ctx)
            .await
            .unwrap();
        assert!(!res4.is_error, "{}", res4.content);
        let v4: Value = serde_json::from_str(&res4.content).unwrap();
        assert_eq!(v4["vuln"]["author"], "main");
        assert_eq!(v4["vuln"]["owner"], Value::Null);
        assert_eq!(v4["vuln"]["session_id"], Value::Null);
        assert_eq!(pool.vuln_store().len(), 3);

        // Explicit `poc` on traffic_id mode overwrites; a later update omitting `poc` preserves it.
        let explicit_poc = "curl -X GET 'http://plain.test/x' -H 'X-Test: 1'";
        let res5 = tool
            .call(
                json!({
                    "traffic_id": plain_id, "category": "info_leak", "verdict": "suspected",
                    "poc": explicit_poc
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res5.is_error, "{}", res5.content);
        assert_eq!(serde_json::from_str::<Value>(&res5.content).unwrap()["vuln"]["poc"], explicit_poc);
        let res6 = tool
            .call(
                json!({"traffic_id": plain_id, "category": "info_leak", "verdict": "confirmed"}),
                &ctx,
            )
            .await
            .unwrap();
        let v6: Value = serde_json::from_str(&res6.content).unwrap();
        assert_eq!(v6["updated"], true);
        assert_eq!(v6["vuln"]["poc"], explicit_poc, "omitted poc keeps explicit PoC");
        assert_eq!(pool.vuln_store().len(), 4);

        let miss = tool
            .call(json!({"traffic_id": 4242, "category": "sqli", "verdict": "confirmed"}), &ctx)
            .await
            .unwrap();
        assert!(miss.is_error);
        assert!(miss.content.contains("traffic entry 4242 not found"), "{}", miss.content);

        let invalid = tool
            .call(json!({"traffic_id": 4242, "category": "nope", "verdict": "confirmed"}), &ctx)
            .await
            .unwrap();
        assert!(invalid.is_error);
        assert_eq!(pool.vuln_store().len(), 4);
    }

    #[tokio::test]
    async fn annotate_tool_url_mode_records_manual_finding_and_upserts() {
        let (_store, pool) = make_pool(BrowserPolicyConfig::default());
        let dir = TempDir::new("annotate-url-mode");
        let mut ctx = dir.ctx();
        ctx.caller_id = Some("subagent-curl".into());
        ctx.session_id = Some("sess-curl".into());
        ctx.project_id = Some("proj-curl".into());
        let tool = TrafficAnnotateTool::with_pool(pool.clone());

        let res = tool
            .call(
                json!({
                    "url": "https://target.test/api/item?id=1",
                    "method": "post",
                    "category": "sqli",
                    "verdict": "confirmed",
                    "param": "id",
                    "payload": "' OR 1=1--",
                    "note": "curl proved error-based SQLi"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["updated"], false);
        let vuln = &v["vuln"];
        let tid = vuln["traffic_id"].as_u64().unwrap();
        assert!(crate::vulns::is_manual_traffic_id(tid), "synthetic id: {tid}");
        assert_eq!(
            tid,
            crate::vulns::manual_traffic_id_for_project(
                Some("proj-curl"),
                "POST",
                "https://target.test/api/item?id=1",
                "sqli",
                Some("id"),
            )
        );
        assert_eq!(vuln["url"], "https://target.test/api/item?id=1");
        assert_eq!(vuln["method"], "POST");
        assert_eq!(vuln["path"], "/api/item");
        assert_eq!(vuln["session_id"], "sess-curl");
        assert_eq!(vuln["project_id"], "proj-curl");
        assert_eq!(vuln["owner"], "subagent-curl");
        assert_eq!(vuln["author"], "subagent-curl");
        // Manual url mode auto-fills a minimal raw HTTP request packet when none was supplied.
        let auto_poc = vuln["poc"].as_str().expect("auto-generated PoC");
        assert_eq!(
            auto_poc,
            "POST /api/item?id=1 HTTP/1.1\r\nHost: target.test\r\n\r\n",
            "{auto_poc:?}"
        );
        assert_eq!(pool.vuln_store().len(), 1);

        // Same url+category+param -> upsert (updated=true, no new record); an explicit `poc`
        // is preserved verbatim.
        let explicit_poc = "curl -X POST 'https://target.test/api/item?id=1' --data-raw 'id=1 OR 1=1--'";
        let res2 = tool
            .call(
                json!({
                    "url": "https://target.test/api/item?id=1",
                    "method": "POST",
                    "category": "sqli",
                    "verdict": "confirmed",
                    "param": "id",
                    "poc": explicit_poc,
                    "note": "re-verified"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res2.is_error, "{}", res2.content);
        let v2: Value = serde_json::from_str(&res2.content).unwrap();
        assert_eq!(v2["updated"], true);
        assert_eq!(v2["vuln"]["id"], vuln["id"]);
        assert_eq!(v2["vuln"]["note"], "re-verified");
        assert_eq!(v2["vuln"]["poc"], explicit_poc);
        assert_eq!(pool.vuln_store().len(), 1);

        // Re-annotating without `poc` (auto minimal HTTP packet) keeps the stored explicit PoC.
        let res2b = tool
            .call(
                json!({
                    "url": "https://target.test/api/item?id=1",
                    "method": "POST",
                    "category": "sqli",
                    "verdict": "suspected",
                    "param": "id"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res2b.is_error, "{}", res2b.content);
        let v2b: Value = serde_json::from_str(&res2b.content).unwrap();
        assert_eq!(v2b["updated"], true);
        assert_eq!(v2b["vuln"]["poc"], explicit_poc);
        assert_eq!(pool.vuln_store().len(), 1);

        // Different url -> new record; default method GET and derived path.
        let res3 = tool
            .call(
                json!({
                    "url": "https://other.test/a/b?c=d",
                    "category": "sqli",
                    "verdict": "suspected"
                }),
                &ctx,
            )
            .await
            .unwrap();
        let v3: Value = serde_json::from_str(&res3.content).unwrap();
        assert_eq!(v3["updated"], false);
        assert_eq!(v3["vuln"]["method"], "GET");
        assert_eq!(v3["vuln"]["path"], "/a/b");
        assert_ne!(v3["vuln"]["traffic_id"], vuln["traffic_id"]);
        assert_eq!(pool.vuln_store().len(), 2);

        // Explicit path overrides URL derivation.
        let res4 = tool
            .call(
                json!({
                    "url": "https://other.test/a/b?c=d",
                    "path": "/custom/path",
                    "category": "xss",
                    "verdict": "not_vulnerable"
                }),
                &ctx,
            )
            .await
            .unwrap();
        let v4: Value = serde_json::from_str(&res4.content).unwrap();
        assert_eq!(v4["vuln"]["path"], "/custom/path");

        // Missing both traffic_id and url -> validation error.
        let missing = tool
            .call(json!({"category": "sqli", "verdict": "confirmed"}), &ctx)
            .await
            .unwrap();
        assert!(missing.is_error);
        assert!(missing.content.contains("traffic_id") && missing.content.contains("url"), "{}", missing.content);

        // Unknown traffic_id keeps original error plus url-mode hint.
        let miss = tool
            .call(json!({"traffic_id": 987654, "category": "sqli", "verdict": "confirmed"}), &ctx)
            .await
            .unwrap();
        assert!(miss.is_error);
        assert!(miss.content.contains("traffic entry 987654 not found"), "{}", miss.content);
        assert!(miss.content.contains("url"), "{}", miss.content);
        assert_eq!(pool.vuln_store().len(), 3);
    }

    #[tokio::test]
    async fn replay_tool_annotate_targets_upsert_and_failure_paths() {
        let (port, _rx) = spawn_capture_server(5).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let url = format!("http://127.0.0.1:{port}/vuln");
        store.handle_notification_tagged(
            &json!({
                "key": "orig", "phase": "request", "owner": "main",
                "request": {"method": "GET", "url": url, "headers": {}, "timestamp_ms": 1}
            }),
            Some("s1"),
            Some("inst"),
        );
        store.handle_notification(&json!({
            "key": "orig", "phase": "response",
            "response": {
                "status": 200, "status_text": "OK", "mime": "text/plain", "headers": {},
                "body": "ok", "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": 2
            }
        }));
        let orig_id = store.query(&TrafficFilter::default())[0].id;

        let dir = TempDir::new("replay-annotate");
        let mut ctx = dir.ctx();
        ctx.session_id = Some("s1".into());
        ctx.caller_id = Some("main".into());
        let tool = TrafficReplayTool::with_pool(pool.clone());

        // 1) default target `both`: primary original, related replay.
        let res = tool
            .call(
                json!({
                    "id": orig_id,
                    "annotate": {
                        "category": "sqli", "verdict": "confirmed",
                        "confidence": "high", "param": "id", "payload": "1 OR 1=1",
                        "note": "error-based proof"
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("Annotation recorded: #1 sqli confirmed"), "{}", res.content);
        let summary = res.summary.as_deref().unwrap();
        assert!(summary.contains("annotation #1 sqli confirmed"), "{summary}");
        let record1 = pool.vuln_store().get(1).unwrap();
        assert_eq!(record1.traffic_id, orig_id);
        assert_eq!(record1.related_traffic_ids, vec![2]);
        assert_eq!(record1.category_label, "SQL 注入");
        assert_eq!(record1.url.as_deref(), Some(url.as_str()));
        assert_eq!(record1.method.as_deref(), Some("GET"));
        assert_eq!(record1.session_id.as_deref(), Some("s1"));
        assert_eq!(record1.owner.as_deref(), Some("main"));
        assert_eq!(record1.author.as_deref(), Some("main"));
        assert_eq!(record1.param.as_deref(), Some("id"));
        assert_eq!(record1.confidence.as_deref(), Some("high"));
        // Replay annotations also auto-generate a raw HTTP/1.1 request packet from the replayed
        // request (curl only when the body cannot be embedded as text).
        let record1_poc = record1.poc.as_deref().expect("auto-generated PoC");
        assert!(record1_poc.starts_with("GET /vuln HTTP/1.1\r\n"), "{record1_poc:?}");
        assert!(record1_poc.contains(&format!("\r\nHost: 127.0.0.1:{port}\r\n")), "{record1_poc:?}");
        assert!(record1_poc.ends_with("\r\n\r\n"), "{record1_poc:?}");
        assert_eq!(pool.vuln_store().list_for_traffic(2).len(), 1);

        // 2) target `replay`: primary replay entry, related original.
        let res = tool
            .call(
                json!({
                    "id": orig_id,
                    "annotate": {"category": "xss", "verdict": "suspected", "note": "replay reflection"},
                    "annotate_target": "replay"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let record2 = pool.vuln_store().list(&VulnFilter { category: Some("xss".into()), ..Default::default() }).0;
        assert_eq!(record2.len(), 1);
        let record2 = &record2[0];
        let replay2 = store.query(&TrafficFilter::default()).into_iter().find(|e| e.source == "repeater" && e.id != 2).unwrap().id;
        assert_eq!(record2.traffic_id, replay2);
        assert_eq!(record2.related_traffic_ids, vec![orig_id]);
        assert_eq!(pool.vuln_store().list_for_traffic(orig_id).iter().filter(|r| r.category == "xss").count(), 1);

        // 3) target `original` on existing (orig, sqli) -> update and merge replay link.
        let res = tool
            .call(
                json!({
                    "id": orig_id,
                    "annotate": {"category": "sqli", "verdict": "not_vulnerable", "note": "patched?"},
                    "annotate_target": "original"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let record1b = pool.vuln_store().get(1).unwrap();
        assert_eq!(record1b.traffic_id, orig_id);
        assert_eq!(record1b.verdict, "not_vulnerable");
        assert_eq!(record1b.related_traffic_ids.len(), 2);
        assert_eq!(record1b.related_traffic_ids[0], 2);
        assert_ne!(record1b.related_traffic_ids[1], 2);
        assert_eq!(record1b.param.as_deref(), Some("id"), "prior fields preserved");
        assert_eq!(
            record1b.poc.as_deref(),
            record1.poc.as_deref(),
            "auto PoC preserved on update"
        );
        assert_eq!(pool.vuln_store().len(), 2);

        // 4) url-only replay (no original id): target both -> primary is the replay entry.
        let res = tool
            .call(
                json!({
                    "url": url,
                    "annotate": {"category": "ssrf", "verdict": "confirmed"},
                    "annotate_target": "both"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let ssrf = pool
            .vuln_store()
            .list(&VulnFilter { category: Some("ssrf".into()), ..Default::default() })
            .0;
        assert_eq!(ssrf.len(), 1);
        assert!(ssrf[0].related_traffic_ids.is_empty());
        let newest_replay = store.query(&TrafficFilter::default())[0].id;
        assert_eq!(ssrf[0].traffic_id, newest_replay);
        assert_eq!(ssrf[0].session_id.as_deref(), Some("s1"));
        assert_eq!(ssrf[0].author.as_deref(), Some("main"));
        assert_eq!(pool.vuln_store().len(), 3);

        // 5) No annotate -> replay succeeds without creating annotations.
        let res = tool.call(json!({"id": orig_id}), &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(!res.content.contains("Annotation recorded"));
        assert_eq!(pool.vuln_store().len(), 3);

        // Invalid annotate is rejected before any request/animation.
        let res = tool
            .call(
                json!({"url": url, "annotate": {"category": "bogus", "verdict": "confirmed"}}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("category"), "{}", res.content);

        // Replay failure (policy) with a valid annotate records nothing.
        let res = tool
            .call(
                json!({
                    "url": "http://169.254.169.254/latest/meta-data/",
                    "annotate": {"category": "ssrf", "verdict": "confirmed"}
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert_eq!(pool.vuln_store().len(), 3);
    }

    #[tokio::test]
    async fn replay_annotate_unstored_entry_uses_manual_id_and_manual_poc() {
        let (port, rx) = spawn_capture_server(1).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let dir_tmp = std::env::temp_dir().join(format!("oxsy-tp-unstored-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir_tmp).unwrap();
        let traffic = Arc::new(TrafficStore::new(TrafficConfig {
            max_entries: 0,
            ..TrafficConfig::default()
        }));
        let base = BrowserManagerConfig {
            screenshot_dir: dir_tmp.join("browser"),
            policy,
            ..Default::default()
        };
        let pool = Arc::new(BrowserPool::new(
            base,
            Arc::clone(&traffic),
            dir_tmp.join("profiles"),
            dir_tmp.join("browser"),
        ));
        let url = format!("http://127.0.0.1:{port}/unstored?x=1");
        let dir = TempDir::new("replay-unstored-annotate");
        let mut ctx = dir.ctx();
        ctx.session_id = Some("ctx-sess".into());
        ctx.caller_id = Some("ctx-agent".into());
        ctx.project_id = Some("proj-ctx".into());
        let tool = TrafficReplayTool::with_pool(pool.clone());

        let res = tool
            .call(
                json!({
                    "url": url,
                    "method": "POST",
                    "annotate": {
                        "category": "sqli", "verdict": "confirmed", "param": "x",
                        "note": "unstored replay finding"
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("not recorded"), "{}", res.content);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
        assert!(traffic.is_empty(), "storage disabled: replay not stored");

        let records = pool.vuln_store().list(&VulnFilter::default()).0;
        assert_eq!(records.len(), 1);
        let record = &records[0];
        let expected_tid = manual_traffic_id_for_project(
            ctx.project_id.as_deref(),
            "POST",
            &url,
            "sqli",
            Some("x"),
        );
        assert!(
            crate::vulns::is_manual_traffic_id(record.traffic_id),
            "synthetic id: {}",
            record.traffic_id
        );
        assert_eq!(record.traffic_id, expected_tid);
        assert_ne!(record.traffic_id, 0, "no ghost traffic_id 0");
        assert!(
            record.related_traffic_ids.is_empty(),
            "0 must not be linked: {:?}",
            record.related_traffic_ids
        );
        let expected_poc = manual_poc_for("POST", &url);
        assert_eq!(record.poc.as_deref(), Some(expected_poc.as_str()));
        assert!(expected_poc.starts_with("POST /unstored?x=1 HTTP/1.1\r\n"), "{expected_poc:?}");
        assert_eq!(record.url.as_deref(), Some(url.as_str()));
        assert_eq!(record.method.as_deref(), Some("POST"));
        assert_eq!(record.path.as_deref(), Some("/unstored"));
        assert_eq!(record.session_id.as_deref(), Some("ctx-sess"));
        assert_eq!(record.owner.as_deref(), Some("ctx-agent"));
        assert_eq!(record.project_id.as_deref(), Some("proj-ctx"));
        let _ = std::fs::remove_dir_all(&dir_tmp);
    }

    #[tokio::test]
    async fn replay_annotate_uses_primary_attribution_and_keeps_explicit_poc() {
        let (port, _rx) = spawn_capture_server(3).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let url = format!("http://127.0.0.1:{port}/attr");
        // Original entry attributed to proj-ctx / sess-orig / orig-owner.
        store.handle_notification_for_project(
            &json!({
                "key": "orig-attr", "phase": "request", "owner": "orig-owner",
                "request": {"method": "GET", "url": url, "headers": {}, "timestamp_ms": 1}
            }),
            Some("sess-orig"),
            Some("inst"),
            Some("proj-ctx"),
        );
        store.handle_notification(&json!({
            "key": "orig-attr", "phase": "response",
            "response": {
                "status": 200, "status_text": "OK", "mime": "text/plain", "headers": {},
                "body": "ok", "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": 2
            }
        }));
        let orig_id = store.query(&TrafficFilter::default())[0].id;
        let dir = TempDir::new("replay-annotate-attribution");
        let mut ctx = dir.ctx();
        ctx.session_id = Some("ctx-sess".into());
        ctx.caller_id = Some("ctx-agent".into());
        ctx.project_id = Some("proj-ctx".into());
        let tool = TrafficReplayTool::with_pool(pool.clone());

        // Primary original: session/owner come from the original summary (consistent with
        // `traffic_annotate`), not from the calling context. Explicit PoC is stored.
        let explicit = "curl -X GET 'http://127.0.0.1/attr' -H 'X-Test: 1'";
        let res = tool
            .call(
                json!({
                    "id": orig_id,
                    "annotate": {"category": "xss", "verdict": "confirmed", "poc": explicit},
                    "annotate_target": "original"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let record = pool.vuln_store().get(1).unwrap();
        assert_eq!(record.session_id.as_deref(), Some("sess-orig"));
        assert_eq!(record.owner.as_deref(), Some("orig-owner"));
        assert_eq!(record.poc.as_deref(), Some(explicit));

        // Same target without `poc`: the auto PoC must not overwrite the stored explicit one.
        let res = tool
            .call(
                json!({
                    "id": orig_id,
                    "annotate": {"category": "xss", "verdict": "suspected"},
                    "annotate_target": "original"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let record2 = pool.vuln_store().get(1).unwrap();
        assert_eq!(record2.poc.as_deref(), Some(explicit));
        assert_eq!(record2.verdict, "suspected");

        // Target replay: attribution follows the replay entry's stored summary.
        let res = tool
            .call(
                json!({
                    "id": orig_id,
                    "annotate": {"category": "sqli", "verdict": "confirmed"},
                    "annotate_target": "replay"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let replay_rec = pool
            .vuln_store()
            .list(&VulnFilter { category: Some("sqli".into()), ..Default::default() })
            .0;
        assert_eq!(replay_rec.len(), 1);
        assert_eq!(replay_rec[0].session_id.as_deref(), Some("ctx-sess"));
        assert_eq!(replay_rec[0].owner.as_deref(), Some("ctx-agent"));
        assert!(replay_rec[0].related_traffic_ids.contains(&orig_id));
        assert_ne!(replay_rec[0].traffic_id, 0);
        assert_ne!(replay_rec[0].traffic_id, orig_id);
    }

    #[tokio::test]
    async fn traffic_get_and_query_include_annotations() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        store.handle_notification(&json!({
            "key": "a", "phase": "request",
            "request": {"method": "GET", "url": "http://a.test/one", "headers": {}, "timestamp_ms": 1}
        }));
        store.handle_notification(&json!({
            "key": "a", "phase": "response",
            "response": {
                "status": 200, "status_text": "OK", "mime": "text/plain", "headers": {},
                "body": "ok", "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": 2
            }
        }));
        store.handle_notification(&json!({
            "key": "b", "phase": "request",
            "request": {"method": "GET", "url": "http://b.test/two", "headers": {}, "timestamp_ms": 2}
        }));
        let snapshot = TrafficSnapshot::from_detail(&store.get(1).unwrap());
        pool.vuln_store()
            .add_or_update(
                NewVuln {
                    traffic_id: 1,
                    related_traffic_ids: vec![2],
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    note: Some("evidence".into()),
                    author: Some("main".into()),
                    ..Default::default()
                },
                snapshot,
            )
            .unwrap();

        let dir = TempDir::new("traffic-annotations");
        let ctx = dir.ctx();
        let g = TrafficGetTool::with_pool(pool.clone());
        for id in [1u64, 2] {
            let res = g.call(json!({"id": id}), &ctx).await.unwrap();
            assert!(!res.is_error, "{}", res.content);
            let v: Value = serde_json::from_str(&res.content).unwrap();
            let anns = v["annotations"].as_array().unwrap();
            assert_eq!(anns.len(), 1, "id {id}: {v}");
            assert_eq!(anns[0]["id"], 1);
            assert_eq!(anns[0]["category"], "sqli");
            assert_eq!(anns[0]["verdict"], "confirmed");
            assert_eq!(anns[0]["note"], "evidence");
        }

        // traffic_query compact rows include id/category/verdict only when present.
        store.handle_notification(&json!({
            "key": "c", "phase": "request",
            "request": {"method": "GET", "url": "http://c.test/three", "headers": {}, "timestamp_ms": 3}
        }));
        let q = TrafficQueryTool::with_pool(pool);
        let res = q.call(json!({}), &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        let lines: Vec<Value> = res
            .content
            .lines()
            .skip(1)
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(lines.len(), 3);
        for line in &lines {
            let id = line["id"].as_u64().unwrap();
            if id == 1 || id == 2 {
                let anns = line["annotations"].as_array().unwrap();
                assert_eq!(anns.len(), 1);
                assert_eq!(anns[0]["id"], 1);
                assert_eq!(anns[0]["category"], "sqli");
                assert_eq!(anns[0]["verdict"], "confirmed");
                assert!(anns[0].get("note").is_none(), "compact annotations: {anns:?}");
            } else {
                assert!(line.get("annotations").is_none(), "id 3 has no annotations: {line}");
            }
        }
    }

    #[tokio::test]
    async fn query_tool_scopes_to_caller_project_and_reports_skipped() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        store.handle_notification_for_project(
            &sample_notif("pa", "http://a.test/one", "GET"), Some("s1"), Some("i"), Some("proj-a"),
        );
        store.handle_notification_for_project(
            &sample_notif("pb", "http://b.test/two", "POST"), Some("s2"), Some("i"), Some("proj-b"),
        );
        store.handle_notification_for_project(
            &sample_notif("pa2", "http://a.test/three", "GET"), Some("s1"), Some("i"), Some("proj-a"),
        );
        let dir = TempDir::new("traffic-query-project");
        let mut ctx = dir.ctx();
        ctx.project_id = Some("proj-a".into());
        let q = TrafficQueryTool::with_pool(pool);

        // Default scope follows the caller's project_id.
        let res = q.call(json!({}), &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("Found 2 matching traffic entries"), "{}", res.content);
        assert!(res.content.contains("http://a.test/one") && res.content.contains("http://a.test/three"));
        assert!(!res.content.contains("b.test/two"), "{}", res.content);
        assert!(res.content.contains("\"project_id\":\"proj-a\""), "{}", res.content);

        // Explicit project_id from the model cannot widen the caller's project scope.
        let res_b = q.call(json!({"project_id": "proj-b"}), &ctx).await.unwrap();
        assert!(res_b.content.contains("Found 2 matching traffic entries"), "{}", res_b.content);
        assert!(res_b.content.contains("a.test/one") && res_b.content.contains("a.test/three"));
        assert!(!res_b.content.contains("b.test/two"), "{}", res_b.content);

        // Truncation by `limit` reports skipped count in header + summary.
        let res_lim = q.call(json!({"limit": 1}), &ctx).await.unwrap();
        assert!(
            res_lim.content.contains("Found 2 matching traffic entries (showing 1; 1 skipped; newest first):"),
            "{}",
            res_lim.content
        );
        assert_eq!(res_lim.summary.as_deref(), Some("traffic_query → 1 entries (1 skipped)"));
        let lines: Vec<Value> = res_lim
            .content
            .lines()
            .skip(1)
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(lines.len(), 1);
    }

    #[tokio::test]
    async fn replay_tool_decodes_base64_body_and_attributes_owner() {
        let (port, rx) = spawn_capture_server(3).await;
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let (store, pool) = make_pool(policy);
        let url = format!("http://127.0.0.1:{port}/b64");
        // Seed an original entry owned by "main" to verify owner inheritance when caller_id is absent.
        store.handle_notification(&json!({
            "key": "orig-owner", "phase": "request", "owner": "main",
            "request": {"method": "GET", "url": url, "headers": {}, "timestamp_ms": 1}
        }));
        let orig_id = store.query(&TrafficFilter::default())[0].id;

        let dir = TempDir::new("traffic-replay-b64");
        let mut ctx = dir.ctx();
        ctx.caller_id = Some("sub-9".into());
        ctx.project_id = Some("proj-x".into());
        let tool = TrafficReplayTool::with_pool(pool);

        let raw: Vec<u8> = vec![0, 1, 2, 255, 254, b'A', b'\n'];
        let b64 = base64_encode(&raw);
        let res = tool
            .call(json!({"url": url, "method": "POST", "body": b64, "body_encoding": "base64"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        // is_base64 boolean alias.
        let res2 = tool
            .call(
                json!({"url": url, "method": "PUT", "body": base64_encode(b"alias-bytes"), "is_base64": true}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res2.is_error, "{}", res2.content);
        // Replay by id with no caller_id inherits the original entry's owner.
        let bare = dir.ctx();
        let res3 = tool.call(json!({"id": orig_id}), &bare).await.unwrap();
        assert!(!res3.is_error, "{}", res3.content);

        let captured = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(captured[0].1, raw, "base64 body decoded to raw bytes");
        assert_eq!(captured[1].1, b"alias-bytes");
        assert!(captured[2].1.is_empty(), "GET replay has no body");

        let entries = store.query(&TrafficFilter::default());
        assert_eq!(entries.len(), 4);
        let replay = |method: &str| -> TrafficDetail {
            let row = entries.iter().find(|e| e.source == "repeater" && e.method == method).unwrap();
            store.get(row.id).unwrap()
        };
        let post = replay("POST");
        assert_eq!(post.summary.owner.as_deref(), Some("sub-9"), "owner from ctx.caller_id");
        assert_eq!(post.summary.project_id.as_deref(), Some("proj-x"));
        let req = post.request.unwrap();
        assert_eq!(req.body_encoding, BodyEncoding::Base64);
        assert_eq!(base64_decode(req.body.as_deref().unwrap()).unwrap(), raw);
        assert_eq!(replay("PUT").summary.owner.as_deref(), Some("sub-9"));
        let inherited = entries.iter().find(|e| e.source == "repeater" && e.method == "GET").unwrap();
        assert_eq!(inherited.owner.as_deref(), Some("main"), "inherits original owner");

        // Invalid base64 is rejected before any outbound request.
        let bad = tool
            .call(json!({"url": url, "body": "!!!", "body_encoding": "base64"}), &ctx)
            .await
            .unwrap();
        assert!(bad.is_error && bad.content.contains("base64"), "{}", bad.content);
    }

    #[tokio::test]
    async fn replay_redirects_are_policy_checked_on_every_hop() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/").to_string();
                    let (status, extra, body) = match path.as_str() {
                        "/to-metadata" => (302, "Location: http://169.254.169.254/latest/meta-data/\r\n", ""),
                        "/to-private" => (302, "Location: http://10.0.0.5/secret\r\n", ""),
                        "/to-file" => (302, "Location: file:///etc/passwd\r\n", ""),
                        "/loop" => (302, "Location: /loop\r\n", ""),
                        "/to-landing" => (302, "Location: /landing\r\n", ""),
                        "/landing" => (200, "", "landed"),
                        _ => (200, "", "ok"),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        // 127.0.0.1 is explicitly allowed; redirect hops to private/metadata/file targets must fail.
        let policy = BrowserPolicyConfig {
            allow_domains: vec!["127.0.0.1".into()],
            block_private: true,
            ..Default::default()
        };
        let (store, pool) = make_pool(policy);
        let dir = TempDir::new("traffic-replay-redirect");
        let ctx = dir.ctx();
        let tool = TrafficReplayTool::with_pool(pool);
        let base = format!("http://127.0.0.1:{port}");

        for (path, needle) in [
            ("/to-metadata", "policy"),
            ("/to-private", "policy"),
            ("/to-file", "policy"),
        ] {
            let res = tool
                .call(json!({"url": format!("{base}{path}"), "follow_redirects": true}), &ctx)
                .await
                .unwrap();
            assert!(res.is_error, "{path}: {}", res.content);
            assert!(res.content.contains("403") && res.content.contains(needle), "{path}: {}", res.content);
            assert!(store.is_empty(), "{path} must not record a replay entry");
        }

        // Redirect loop is bounded.
        let res = tool
            .call(json!({"url": format!("{base}/loop"), "follow_redirects": true}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("502") && res.content.contains("too many redirects"), "{}", res.content);
        assert!(store.is_empty());

        // Relative redirect to an allowed target still works (manual hop following).
        let res = tool
            .call(json!({"url": format!("{base}/to-landing"), "follow_redirects": true}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("landed"), "{}", res.content);
        assert_eq!(store.len(), 1, "followed redirect records one repeater entry");

        server.abort();
    }

    #[tokio::test]
    async fn traffic_tools_enforce_project_scope_and_redact_get_output() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        let secret = "{{SECRET_zt6fby6k}}".to_string();
        register_redaction_secrets([secret.clone()]);
        store.handle_notification_for_project(
            &json!({
                "key": "pa", "phase": "request",
                "request": {
                    "method": "POST", "url": "http://a.test/login",
                    "headers": {"Cookie": "c=v1", "Authorization": "Bearer tok", "X-Api-Key": "k1", "X-Trace": "1"},
                    "body": format!("pass={secret}"), "body_encoding": "text", "timestamp_ms": 1
                }
            }),
            Some("s1"), Some("i"), Some("proj-a"),
        );
        store.handle_notification(&json!({
            "key": "pa", "phase": "response",
            "response": {
                "status": 200, "status_text": "OK", "mime": "text/plain",
                "headers": {"Set-Cookie": "sid=server"},
                "body": base64_encode(format!("echo-{secret}").as_bytes()),
                "body_encoding": "base64", "body_truncated": false, "encoded_data_length": 10
            }
        }));
        store.handle_notification_for_project(
            &json!({
                "key": "pb", "phase": "request",
                "request": {"method": "GET", "url": "http://b.test/secret", "headers": {}, "timestamp_ms": 2}
            }),
            Some("s2"), Some("i"), Some("proj-b"),
        );
        store.handle_notification(&json!({
            "key": "loose", "phase": "request",
            "request": {"method": "GET", "url": "http://loose.test/x", "headers": {}, "timestamp_ms": 3}
        }));
        let rows = store.query(&TrafficFilter::default());
        let id_a = rows.iter().find(|s| s.key == "pa").unwrap().id;
        let id_b = rows.iter().find(|s| s.key == "pb").unwrap().id;
        let id_loose = rows.iter().find(|s| s.key == "loose").unwrap().id;

        // Write an annotation on project B's entry directly to verify query/get never leak it.
        let snapshot_b = TrafficSnapshot::from_detail(&store.get(id_b).unwrap());
        pool.vuln_store()
            .add_or_update(
                NewVuln {
                    traffic_id: id_b,
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    note: Some("project-b-finding".into()),
                    project_id: Some("proj-b".into()),
                    ..Default::default()
                },
                snapshot_b,
            )
            .unwrap();

        let dir = TempDir::new("traffic-tools-scope");
        let mut ctx_a = dir.ctx();
        ctx_a.project_id = Some("proj-a".into());
        let q = TrafficQueryTool::with_pool(pool.clone());
        let g = TrafficGetTool::with_pool(pool.clone());
        let a = TrafficAnnotateTool::with_pool(pool.clone());
        let r = TrafficReplayTool::with_pool(pool.clone());

        // Query: explicit project_id B cannot widen the caller's project scope; annotations from
        // project B never appear.
        let res = q.call(json!({"project_id": "proj-b"}), &ctx_a).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.contains("Found 1 matching traffic entries"), "{}", res.content);
        assert!(res.content.contains("a.test/login"), "{}", res.content);
        assert!(!res.content.contains("b.test/secret"), "{}", res.content);
        assert!(!res.content.contains("project-b-finding"), "{}", res.content);
        assert!(!res.content.contains(&secret), "{}", res.content);

        // Get: mismatched project and unattributed entries both look like not found.
        for id in [id_b, id_loose] {
            let got = g.call(json!({"id": id}), &ctx_a).await.unwrap();
            assert!(got.is_error, "id {id} must be hidden: {}", got.content);
            assert!(got.content.contains("not found"), "{}", got.content);
        }
        // Own project entry: headers masked, body secret redacted, annotations limited to project.
        let got = g.call(json!({"id": id_a}), &ctx_a).await.unwrap();
        assert!(!got.is_error, "{}", got.content);
        let v: Value = serde_json::from_str(&got.content).unwrap();
        let req_headers = &v["request"]["headers"];
        assert_eq!(req_headers["Cookie"], crate::traffic::REDACTED_HEADER_VALUE);
        assert_eq!(req_headers["Authorization"], crate::traffic::REDACTED_HEADER_VALUE);
        assert_eq!(req_headers["X-Api-Key"], crate::traffic::REDACTED_HEADER_VALUE);
        assert_eq!(req_headers["X-Trace"], "1");
        assert_eq!(v["response"]["headers"]["Set-Cookie"], crate::traffic::REDACTED_HEADER_VALUE);
        assert!(!got.content.contains(&secret), "secret leaked through traffic_get: {}", got.content);
        assert!(!got.content.contains("c=v1") && !got.content.contains("Bearer tok"));
        assert!(got.content.contains("***"), "{}", got.content);

        // Annotate: cross-project traffic_id and unattributed entries are rejected as not found;
        // own entry works.
        let denied = a
            .call(
                json!({"traffic_id": id_b, "category": "sqli", "verdict": "not_vulnerable"}),
                &ctx_a,
            )
            .await
            .unwrap();
        assert!(denied.is_error && denied.content.contains("not found"), "{}", denied.content);
        let denied_loose = a
            .call(
                json!({"traffic_id": id_loose, "category": "sqli", "verdict": "not_vulnerable"}),
                &ctx_a,
            )
            .await
            .unwrap();
        assert!(denied_loose.is_error && denied_loose.content.contains("not found"), "{}", denied_loose.content);
        let ok = a
            .call(
                json!({"traffic_id": id_a, "category": "xss", "verdict": "suspected"}),
                &ctx_a,
            )
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        let ok_json: Value = serde_json::from_str(&ok.content).unwrap();
        assert_eq!(ok_json["vuln"]["project_id"], "proj-a");

        // Replay by id: project B / unattributed entries denied before any outbound request;
        // the model cannot override the caller project_id/session_id.
        for bad_id in [id_b, id_loose] {
            let res = r
                .call(json!({"id": bad_id, "project_id": "proj-b", "session_id": "other"}), &ctx_a)
                .await
                .unwrap();
            assert!(res.is_error, "id {bad_id}: {}", res.content);
            assert!(res.content.contains("403") && res.content.contains("cross-project"), "{}", res.content);
            assert!(!res.content.contains("127.0.0.1"), "{}", res.content);
        }
    }

    #[test]
    fn entry_in_caller_scope_unit_rules() {
        // Project-scoped callers only see exact same project.
        assert!(entry_in_caller_scope(Some("pa"), Some("s1"), Some("pa"), Some("s1")));
        assert!(!entry_in_caller_scope(Some("pb"), Some("s1"), Some("pa"), Some("s1")));
        assert!(!entry_in_caller_scope(None, Some("s1"), Some("pa"), Some("s1")));
        // Project-less caller: only unattributed entries or same-session entries.
        assert!(entry_in_caller_scope(None, None, None, None));
        assert!(entry_in_caller_scope(None, Some("s2"), None, Some("s1")));
        assert!(entry_in_caller_scope(None, None, Some("  "), None));
        assert!(entry_in_caller_scope(Some("pb"), Some("s1"), None, Some("s1")));
        assert!(!entry_in_caller_scope(Some("pb"), Some("s2"), None, Some("s1")));
        assert!(!entry_in_caller_scope(Some("pb"), None, None, Some("s1")));
        assert!(!entry_in_caller_scope(Some("pb"), Some("s1"), None, None));
    }

    #[tokio::test]
    async fn unscoped_caller_cannot_read_or_annotate_other_projects_traffic() {
        let (store, pool) = make_pool(BrowserPolicyConfig::default());
        store.handle_notification_for_project(
            &sample_notif("pb", "http://b.test/secret-token", "GET"),
            Some("s-b"), Some("i"), Some("proj-b"),
        );
        store.handle_notification_for_project(
            &sample_notif("pa-same-sess", "http://a.test/same-session", "GET"),
            Some("s-cli"), Some("i"), Some("proj-a"),
        );
        store.handle_notification(&json!({
            "key": "loose-sess", "phase": "request",
            "request": {"method": "GET", "url": "http://loose.test/s", "headers": {}, "timestamp_ms": 3},
            "session_id": "s-other"
        }));
        let rows = store.query(&TrafficFilter::default());
        let id_b = rows.iter().find(|s| s.key == "pb").unwrap().id;
        let id_pa_same = rows.iter().find(|s| s.key == "pa-same-sess").unwrap().id;
        let id_loose = rows.iter().find(|s| s.key == "loose-sess").unwrap().id;

        // Seed an existing verdict on project B's entry.
        let snap_b = TrafficSnapshot::from_detail(&store.get(id_b).unwrap());
        pool.vuln_store()
            .add_or_update(
                NewVuln {
                    traffic_id: id_b,
                    category: "sqli".into(),
                    verdict: "confirmed".into(),
                    note: Some("proj-b-secret-note".into()),
                    project_id: Some("proj-b".into()),
                    session_id: Some("s-b".into()),
                    ..Default::default()
                },
                snap_b,
            )
            .unwrap();

        // Caller with project_id=None but its own session s-cli.
        let dir = TempDir::new("traffic-unscoped-caller");
        let mut ctx = dir.ctx();
        ctx.project_id = None;
        ctx.session_id = Some("s-cli".into());
        let g = TrafficGetTool::with_pool(pool.clone());
        let a = TrafficAnnotateTool::with_pool(pool.clone());

        // Reading another project's entry fails and does not leak URL or note.
        let got_b = g.call(json!({"id": id_b}), &ctx).await.unwrap();
        assert!(got_b.is_error && got_b.content.contains("not found"), "{}", got_b.content);
        assert!(!got_b.content.contains("secret-token") && !got_b.content.contains("proj-b-secret-note"));

        // Annotating another project's entry fails and leaves verdict unchanged.
        let ann_b = a
            .call(json!({"traffic_id": id_b, "category": "sqli", "verdict": "not_vulnerable", "poc": "hijack"}), &ctx)
            .await
            .unwrap();
        assert!(ann_b.is_error && ann_b.content.contains("not found"), "{}", ann_b.content);
        let rec_b = pool.vuln_store().list_for_traffic(id_b).into_iter().find(|v| v.category == "sqli").unwrap();
        assert_eq!(rec_b.verdict, "confirmed");
        assert_eq!(rec_b.note.as_deref(), Some("proj-b-secret-note"));

        // Linking a foreign related_traffic_id is rejected for project-less callers too.
        let ann_rel = a
            .call(
                json!({
                    "url": "http://loose.test/manual", "category": "xss", "verdict": "suspected",
                    "related_traffic_ids": [id_b]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(
            ann_rel.is_error && ann_rel.content.contains("belongs to another project"),
            "{}",
            ann_rel.content
        );

        // Same-session project entry and unattributed entry are accessible; project_id stays null
        // on the vuln when caller has no project but entry has no project.
        let got_loose = g.call(json!({"id": id_loose}), &ctx).await.unwrap();
        assert!(!got_loose.is_error, "{}", got_loose.content);
        let ok_loose = a
            .call(json!({"traffic_id": id_loose, "category": "csrf", "verdict": "suspected"}), &ctx)
            .await
            .unwrap();
        assert!(!ok_loose.is_error, "{}", ok_loose.content);

        // Pure same-session access rule still permits entries recorded under this session.
        assert!(entry_in_caller_scope(
            store.get(id_pa_same).and_then(|d| d.summary.project_id).as_deref(),
            Some("s-cli"),
            None,
            Some("s-cli")
        ));
    }

    // -----------------------------------------------------------------------
    // traffic_replay scope gate + batch probing tests
    // -----------------------------------------------------------------------

    use crate::scope::ScopePolicy;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SOFT404_BODY: &str = "<html><body>soft 404 placeholder page for unknown paths</body></html>";
    const REAL_BODY: &str = "<html><body>REAL_APPLICATION_CONTENT_REAL_APPLICATION_CONTENT_REAL_APPLICATION_CONTENT_REAL_APPLICATION_CONTENT_REAL_APPLICATION_CONTENT</body></html>";

    #[test]
    fn src_sql_injection_depth_guard_allows_proof_and_blocks_deep_payloads() {
        let dir = TempDir::new("traffic-sqli-guard");
        let ctx = ctx_scoped_for_tests(
            &dir,
            ScopePolicy {
                domains: vec!["example.test".into()],
                ..Default::default()
            },
            true,
        );
        let tool = TrafficReplayTool::new();
        let check = |url: &str| {
            tool.check_permissions(&json!({"url": url, "method": "GET"}), &ctx)
        };
        // Proof-only SRC payloads are allowed to reach the target.
        for url in [
            "http://example.test/api?id=1'",
            "http://example.test/api?id=1%20AND%201%3D2--",
            "http://example.test/api?id=1%20ORDER%20BY%203--",
            "http://example.test/api?id=1%20UNION%20SELECT%201%2C2%2C3--",
            "http://example.test/api?id=1%20AND%20SLEEP(3)--",
        ] {
            assert_eq!(check(url), PermissionDecision::Allow, "proof must pass: {url}");
        }
        // Deep extraction / destructive SQL / heavy time payloads are hard-denied in SRC.
        for (url, needle) in [
            ("http://example.test/api?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", "UNION SELECT"),
            ("http://example.test/api?id=1%20AND%20extractvalue(1,concat(0x7e,(SELECT%20table_name%20FROM%20information_schema.tables)))--", "information_schema"),
            ("http://example.test/api?id=1%20AND%20SLEEP(10)--", "时间盲注"),
            ("http://example.test/api?id=1'%3B%20DROP%20TABLE%20users--", "DROP"),
            ("http://example.test/api?id=1%20AND%20LOAD_FILE('/etc/passwd')--", "LOAD_FILE"),
        ] {
            match check(url) {
                PermissionDecision::Deny(reason) => {
                    assert!(reason.contains("SQL 注入深入利用"), "{url}: {reason}");
                    assert!(reason.to_lowercase().contains(&needle.to_lowercase()), "{url}: {reason}");
                }
                other => panic!("deep payload must be denied: {url}, got {other:?}"),
            }
        }
        // Red-team mode is not restricted by the SRC depth guard.
        let red_ctx = ctx_scoped_for_tests(&dir, ScopePolicy { domains: vec!["example.test".into()], ..Default::default() }, false);
        let deep = json!({"url": "http://example.test/api?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", "method": "GET"});
        assert_eq!(tool.check_permissions(&deep, &red_ctx), PermissionDecision::Allow);
    }

    fn ctx_scoped_for_tests(dir: &TempDir, scope: ScopePolicy, src: bool) -> ToolContext {
        use crate::agents::registry::AgentRegistry;
        use crate::agents::runtime::ParentAgentState;
        use crate::agents::testing::{ScriptedProvider, parent_context};
        use crate::tools::registry::ToolRegistry;
        let mut ctx = dir.ctx();
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(&ctx.cwd, None);
        let mut parent = parent_context(provider, ToolRegistry::new(), &ctx.cwd, agents);
        parent.scope = Some(Arc::new(scope));
        if src {
            parent.engagement_mode = crate::engagement::EngagementMode::Src;
        }
        ctx.parent_agent = Some(Arc::new(ParentAgentState::from_context(&parent)));
        ctx
    }

    fn scope_localhost() -> ScopePolicy {
        ScopePolicy { domains: vec!["127.0.0.1".into()], ..ScopePolicy::default() }
    }

    async fn spawn_probe_mock() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let count_srv = Arc::clone(&count);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                count_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) => break None,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) =
                                    buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    break Some(pos + 4);
                                }
                            }
                            Err(_) => break None,
                        }
                    };
                    let Some(he) = header_end else { return };
                    let head = String::from_utf8_lossy(&buf[..he]).into_owned();
                    let mut lines = head.lines();
                    let request_line = lines.next().unwrap_or("");
                    let mut parts = request_line.split_whitespace();
                    let _method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let path = target.split('?').next().unwrap_or(target);
                    let content_length = lines
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    while buf.len() < he + content_length {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let (status_line, body): (&str, &str) = if path == "/real" {
                        ("HTTP/1.1 200 OK", REAL_BODY)
                    } else {
                        ("HTTP/1.1 200 OK", SOFT404_BODY)
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (port, count, handle)
    }

    #[test]
    fn replay_batch_schema_and_validation_flags() {
        let r = TrafficReplayTool::new();
        let schema = r.input_schema();
        let batch = &schema["properties"]["batch"];
        assert_eq!(batch["type"], "object");
        assert_eq!(batch["required"], json!(["base_url"]));
        assert_eq!(batch["properties"]["concurrency"]["maximum"], 8);
        assert_eq!(batch["properties"]["rate_per_sec"]["maximum"], 20);
        assert_eq!(batch["properties"]["timeout_ms"]["maximum"], 30000);
        assert_eq!(batch["properties"]["max_paths"]["maximum"], 100);
        assert_eq!(batch["properties"]["allow_bypass"]["default"], false);
        assert!(schema.get("required").is_none(), "top-level replay stays non-required");

        let dir = TempDir::new("traffic-batch-schema");
        let ctx = dir.ctx();
        assert!(
            r.validate_input(
                &json!({"batch": {"base_url": "http://127.0.0.1:1", "paths": ["/a"]}}),
                &ctx
            )
            .is_ok()
        );
        assert!(
            r.validate_input(
                &json!({"batch": {"base_url": "http://127.0.0.1:1"}, "id": 1}),
                &ctx
            )
            .is_err()
        );
        assert!(
            r.validate_input(
                &json!({"batch": {"base_url": "http://127.0.0.1:1"}, "url": "http://127.0.0.1:1/"}),
                &ctx
            )
            .is_err()
        );
        assert!(r.validate_input(&json!({"batch": {}}), &ctx).is_err());
        assert!(r.validate_input(&json!({"batch": {"base_url": 5}}), &ctx).is_err());
        assert_eq!(
            r.permission_subject(&json!({"batch": {"base_url": "http://example.test"}})),
            Some("http://example.test".into())
        );
    }

    #[tokio::test]
    async fn batch_rejects_when_scope_missing_or_not_enforced() {
        let (store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-noscope");
        let tool = TrafficReplayTool::with_pool(pool);
        let input = json!({
            "batch": {"base_url": format!("http://127.0.0.1:{port}"), "paths": ["/real"]}
        });

        let no_scope_ctx = dir.ctx();
        let res = tool.call(input.clone(), &no_scope_ctx).await.unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains(
            "batch probing requires project scope to be configured first (set project scope domains/cidrs)"
        ), "{}", res.content);
        assert_eq!(res.summary.as_deref(), Some("traffic_replay: scope required"));

        let empty_scope_ctx =
            ctx_scoped_for_tests(&dir, ScopePolicy::default(), false);
        let res2 = tool.call(input, &empty_scope_ctx).await.unwrap();
        assert!(res2.is_error, "{}", res2.content);
        assert!(res2.content.contains("requires project scope"), "{}", res2.content);

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), 0, "no request may be sent without scope");
        assert!(store.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn batch_rejects_scope_escape_control_and_full_url_paths_without_requests() {
        let (store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-reject");
        let ctx = ctx_scoped_for_tests(&dir, scope_localhost(), false);
        let tool = TrafficReplayTool::with_pool(pool);
        let base = format!("http://127.0.0.1:{port}");

        let res = tool
            .call(
                json!({
                    "batch": {
                        "base_url": base,
                        "paths": [
                            "//evil.com/x",
                            "http://evil.com/admin",
                            "https://evil.com/",
                            "/ok\r\nX-Injected: 1",
                            "/back\\slash"
                        ]
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "all-rejected batch returns ok JSON: {}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["tested"], 0);
        assert_eq!(v["results"].as_array().unwrap().len(), 0);
        assert_eq!(v["baseline"], Value::Null);
        let rejected: Vec<&str> = v["rejected_paths"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(rejected.len(), 5, "{rejected:?}");
        assert!(rejected.contains(&"//evil.com/x"), "{rejected:?}");
        assert!(rejected.contains(&"http://evil.com/admin"), "{rejected:?}");
        assert!(rejected.contains(&"https://evil.com/"), "{rejected:?}");
        assert!(rejected.contains(&"/back\\slash"), "{rejected:?}");

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), 0, "rejected paths must not emit any request");
        assert!(store.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn src_mode_allows_write_methods_with_risk_assessment() {
        let (_store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-src");
        let ctx = ctx_scoped_for_tests(&dir, scope_localhost(), true);
        let tool = TrafficReplayTool::with_pool(pool);

        let post_input = json!({
            "batch": {
                "base_url": format!("http://127.0.0.1:{port}"),
                "paths": ["/real"],
                "method": "POST"
            }
        });
        assert!(
            tool.risk_assessment(&post_input, &ctx).is_some(),
            "SRC POST must still hit the remote write risk gate"
        );
        let res = tool.call(post_input, &ctx).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["tested"], 1);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(count.load(Ordering::SeqCst) > 0, "SRC POST should reach the target for authorized testing");

        // GET remains allowed in SRC mode.
        let ok = tool
            .call(
                json!({
                    "batch": {
                        "base_url": format!("http://127.0.0.1:{port}"),
                        "paths": ["/real"],
                        "method": "GET",
                        "rate_per_sec": 20
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        let v: Value = serde_json::from_str(&ok.content).unwrap();
        assert_eq!(v["tested"], 1);
        server.abort();
    }

    #[tokio::test]
    async fn red_team_bypass_paths_require_allow_bypass_and_cap_variants() {
        let (store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-bypass");
        let ctx = ctx_scoped_for_tests(&dir, scope_localhost(), false);
        let tool = TrafficReplayTool::with_pool(pool);
        let base = format!("http://127.0.0.1:{port}");

        let res = tool
            .call(
                json!({
                    "batch": {
                        "base_url": base,
                        "paths": ["/real", "/admin;.js"],
                        "allow_bypass": false
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("allow_bypass"), "{}", res.content);
        assert!(res.content.contains("bypass"), "{}", res.content);
        assert_eq!(res.summary.as_deref(), Some("traffic_replay: bypass paths blocked"));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), 0, "bypass rejection happens before baseline");
        assert!(store.is_empty());

        // Explicit opt-in allows up to 5 bypass variants.
        let ok = tool
            .call(
                json!({
                    "batch": {
                        "base_url": base,
                        "paths": ["/admin;.js"],
                        "allow_bypass": true,
                        "rate_per_sec": 20
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        let v: Value = serde_json::from_str(&ok.content).unwrap();
        assert_eq!(v["tested"], 1);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let after_ok = count.load(Ordering::SeqCst);
        assert_eq!(after_ok, 2, "baseline + one bypass probe");

        // More than 5 bypass variants is rejected as a batch.
        let too_many = tool
            .call(
                json!({
                    "batch": {
                        "base_url": base,
                        "paths": ["/a;.js", "/b;.js", "/c;.js", "/d;.js", "/e;.js", "/f;.js"],
                        "allow_bypass": true
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(too_many.is_error, "{}", too_many.content);
        assert!(too_many.content.contains("too many bypass"), "{}", too_many.content);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), after_ok, "rejected batch sends no requests");
        server.abort();
    }

    #[tokio::test]
    async fn batch_soft404_marks_baseline_like_responses_and_records_path_probe() {
        let (store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, _count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-soft404");
        let mut ctx = ctx_scoped_for_tests(&dir, scope_localhost(), false);
        ctx.session_id = Some("sess-batch".into());
        ctx.project_id = Some("proj-batch".into());
        ctx.caller_id = Some("agent-recon".into());
        let tool = TrafficReplayTool::with_pool(pool);

        let res = tool
            .call(
                json!({
                    "batch": {
                        "base_url": format!("http://127.0.0.1:{port}"),
                        "paths": ["/real", "/fake1", "/fake2"],
                        "rate_per_sec": 20,
                        "concurrency": 4
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["tested"], 3);
        assert_eq!(v["baseline"]["status"], 200);
        assert_eq!(v["baseline"]["size"], SOFT404_BODY.len() as u64);

        let results = v["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        let by_path = |p: &str| results.iter().find(|it| it["path"] == p).unwrap();
        let real = by_path("/real");
        assert_eq!(real["likely_soft_404"], false, "{real}");
        assert_eq!(real["status"], 200);
        assert_eq!(real["size"], REAL_BODY.len() as u64);
        assert_eq!(real["mime"], "text/html");
        assert_eq!(real["method"], "GET");
        assert_eq!(real["location"], Value::Null);
        assert!(real["duration_ms"].as_f64().is_some());
        assert!(real["url"].as_str().unwrap().ends_with("/real"));
        let real_id = real["traffic_id"].as_u64().unwrap();
        assert!(real_id > 0);

        for fake in ["/fake1", "/fake2"] {
            let it = by_path(fake);
            assert_eq!(it["likely_soft_404"], true, "{fake}: {it}");
            assert_eq!(it["status"], 200);
            assert_eq!(it["size"], SOFT404_BODY.len() as u64);
        }
        let interesting = v["interesting"].as_array().unwrap();
        assert_eq!(interesting.len(), 1, "{interesting:?}");
        assert_eq!(interesting[0]["path"], "/real");

        // Every batch request (baseline + 3 paths) is recorded with source `path_probe` and the
        // caller's session/project/owner attribution.
        let entries = store.query(&TrafficFilter::default());
        assert_eq!(entries.len(), 4, "{entries:?}");
        assert!(entries.iter().all(|e| e.source == "path_probe"), "{entries:?}");
        let real_entry = entries.iter().find(|e| e.id == real_id).expect("real entry");
        assert_eq!(real_entry.session_id.as_deref(), Some("sess-batch"));
        assert_eq!(real_entry.project_id.as_deref(), Some("proj-batch"));
        assert_eq!(real_entry.owner.as_deref(), Some("agent-recon"));
        assert!(real_entry.url.ends_with("/real"));
        assert_eq!(real_entry.method, "GET");
        assert_eq!(real_entry.status, Some(200));
        let baseline_entries: Vec<_> = entries
            .iter()
            .filter(|e| e.path.starts_with("/__oxsy_nf_"))
            .collect();
        assert_eq!(baseline_entries.len(), 1, "{entries:?}");
        server.abort();
    }

    #[tokio::test]
    async fn batch_rate_limit_rate_per_sec_ten_spaces_five_requests() {
        let (_store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-rate");
        let ctx = ctx_scoped_for_tests(&dir, scope_localhost(), false);
        let tool = TrafficReplayTool::with_pool(pool);

        let started = std::time::Instant::now();
        let res = tool
            .call(
                json!({
                    "batch": {
                        "base_url": format!("http://127.0.0.1:{port}"),
                        "paths": ["/p1", "/p2", "/p3", "/p4", "/p5"],
                        "rate_per_sec": 10,
                        "concurrency": 4
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["tested"], 5);
        assert!(
            elapsed >= std::time::Duration::from_millis(400),
            "5 requests at 10/s must take >= 400ms, took {:?}",
            elapsed
        );
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), 6, "baseline + 5 probes");
        server.abort();
    }

    #[tokio::test]
    async fn single_replay_enforces_scope_on_url_and_entry_url() {
        let (store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-replay-scope");
        let tool = TrafficReplayTool::with_pool(pool);
        let base = format!("http://127.0.0.1:{port}");

        // Out-of-scope direct URL: rejected with 403 semantics before any request.
        let out_ctx = ctx_scoped_for_tests(
            &dir,
            ScopePolicy { domains: vec!["allowed.example".into()], ..ScopePolicy::default() },
            false,
        );
        let denied = tool
            .call(json!({"url": format!("{base}/real")}), &out_ctx)
            .await
            .unwrap();
        assert!(denied.is_error, "{}", denied.content);
        assert!(denied.content.contains("out of scope"), "{}", denied.content);
        assert!(denied.content.contains("403"), "{}", denied.content);
        assert_eq!(denied.summary.as_deref(), Some("traffic_replay: out of scope"));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert!(store.is_empty());

        // In-scope replay still works unchanged.
        let in_ctx = ctx_scoped_for_tests(&dir, scope_localhost(), false);
        let ok = tool
            .call(json!({"url": format!("{base}/real")}), &in_ctx)
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        assert!(ok.content.contains("Replay recorded as traffic entry #"), "{}", ok.content);
        let entries = store.query(&TrafficFilter::default());
        assert_eq!(entries.len(), 1);
        let entry_id = entries[0].id;
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let after_ok = count.load(Ordering::SeqCst);
        assert_eq!(after_ok, 1);

        // Replaying by `id` resolves the entry URL and still rejects it when out of scope.
        let denied_by_id = tool
            .call(json!({"id": entry_id}), &out_ctx)
            .await
            .unwrap();
        assert!(denied_by_id.is_error, "{}", denied_by_id.content);
        assert!(denied_by_id.content.contains("out of scope"), "{}", denied_by_id.content);
        assert_eq!(denied_by_id.summary.as_deref(), Some("traffic_replay: out of scope"));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), after_ok, "out-of-scope id replay sends nothing");
        assert_eq!(store.len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn batch_wordlist_loads_safe_file_and_rejects_traversal_names() {
        let (store, pool) = make_pool(BrowserPolicyConfig { block_private: false, ..Default::default() });
        let (port, count, server) = spawn_probe_mock().await;
        let dir = TempDir::new("traffic-batch-wordlist");
        let wl_dir = dir.path().join(".0xsy").join("wordlists");
        std::fs::create_dir_all(&wl_dir).unwrap();
        std::fs::write(wl_dir.join("probe.txt"), "# comment\nreal\n/extra\n\n").unwrap();
        let ctx = ctx_scoped_for_tests(&dir, scope_localhost(), false);
        let tool = TrafficReplayTool::with_pool(pool);
        let base = format!("http://127.0.0.1:{port}");

        let ok = tool
            .call(
                json!({
                    "batch": {
                        "base_url": base,
                        "wordlist": "probe.txt",
                        "rate_per_sec": 20
                    }
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!ok.is_error, "{}", ok.content);
        let v: Value = serde_json::from_str(&ok.content).unwrap();
        assert_eq!(v["tested"], 2, "{}", ok.content);
        let mut paths: Vec<&str> = v["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|it| it["path"].as_str())
            .collect();
        paths.sort();
        assert_eq!(paths, vec!["/extra", "/real"]);
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let after_ok = count.load(Ordering::SeqCst);
        assert_eq!(after_ok, 3, "baseline + 2 wordlist paths");
        assert_eq!(store.len(), 3);

        for bad in ["../secret.txt", "sub/dir.txt", "a b.txt"] {
            let denied = tool
                .call(
                    json!({
                        "batch": {"base_url": base, "wordlist": bad}
                    }),
                    &ctx,
                )
                .await
                .unwrap();
            assert!(denied.is_error, "{bad}: {}", denied.content);
            assert!(denied.content.contains("invalid wordlist file name"), "{bad}: {}", denied.content);
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), after_ok, "invalid wordlists send no requests");
        server.abort();
    }

    #[tokio::test]
    async fn browser_replay_forwards_scope_to_the_sidecar() {
        use crate::browser::fake::FakeSidecar;
        let dir = TempDir::new("replay-browser-scope");
        let fake = FakeSidecar::new("replay-browser-scope-fake");
        let store = Arc::new(crate::traffic::TrafficStore::new(crate::traffic::TrafficConfig::default()));
        let pool = Arc::new(crate::browser::BrowserPool::new(
            fake.config(),
            Arc::clone(&store),
            dir.path().join("profiles"),
            dir.path().join("shots"),
        ));
        let tool = TrafficReplayTool::with_pool(Arc::clone(&pool));
        let ctx = dir.ctx();
        let scope = crate::scope::ScopePolicy {
            domains: vec!["127.0.0.1".into()],
            ..crate::scope::ScopePolicy::default()
        };
        let ctx = crate::tools::contract::tool_ctx_with_test_scope(ctx, scope);
        let res = tool
            .call(
                json!({
                    "url": "http://127.0.0.1:9/api",
                    "method": "GET",
                    "via": "browser",
                    "timeout_ms": 5000
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let inst = pool.most_recent_instance().expect("browser instance");
        assert_eq!(
            inst.manager.scope().and_then(|policy| policy.domains.first().cloned()),
            Some("127.0.0.1".to_string()),
            "browser replay must forward the scope to the manager"
        );
        let start_params: Value = serde_json::from_str(
            &std::fs::read_to_string(inst.manager.screenshot_dir().join("start_params.json"))
                .expect("start params written"),
        )
        .unwrap();
        assert_eq!(start_params["scope"]["domains"], json!(["127.0.0.1"]));
        inst.manager.stop().await;
        let _ = store;
    }
}
