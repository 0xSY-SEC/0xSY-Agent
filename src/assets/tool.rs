//! Built-in tools for the asset collection feature:
//! * `asset_query` — query the asset data layer (kind / project / session / q, list or summary).
//! * `domain_collect` — run domain report collection (DNS, certificate transparency, registered
//!   mapping-platform/company sources, wildcard baseline, status classification, Whois).
//!
//! Both tools keep the caller's project/session ownership as a hard filter: an explicit
//! `project_id` / `session_id` different from the caller's `ctx` values returns an error (same
//! rule as the `site_map` tool).

use super::domain::{
    DomainCollectOptions, DomainSourceContext, RateLimiter, collect_domain_report,
    registered_domain_sources,
};
use super::{
    AssetFilter, AssetKind, AssetNode, AssetScope, AssetSource, AssetStore, DEFAULT_RATE_LIMIT_PER_SEC,
    default_domain_sources,
};
use crate::browser::BrowserPool;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

pub const ASSET_QUERY_TOOL_NAME: &str = "asset_query";
pub const DOMAIN_COLLECT_TOOL_NAME: &str = "domain_collect";

const ASSET_QUERY_DESCRIPTION: &str = "Query the collected asset inventory (domains, subdomains, IPs, ports/services, certificates, companies, people, API endpoints). Filter by kind, project_id, session_id, unassigned (project_id=null), or substring q; action='list' (default) returns paginated nodes with provenance records, action='summary' returns per-kind counts. Read-only; caller project/session ownership cannot be widened by explicit parameters.";

const DOMAIN_COLLECT_DESCRIPTION: &str = "Run a domain report for a target domain: subdomain candidates from DNS (MX/TXT/NS), certificate transparency (crt.sh), existing JS/traffic data and any registered third-party sources (mapping platforms / company info), wildcard DNS baseline filtering, status classification (HTTP probe only for in-scope domains, rate-limited) and Whois. Results are written to the asset inventory and returned as a report. Caller project/session ownership cannot be widened by explicit parameters.";

fn non_empty_str(input: &Value, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn opt_bool(input: &Value, key: &str, tool: &str) -> Result<Option<bool>, String> {
    match input.get(key).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("{tool}: `{key}` must be a boolean")),
    }
}

fn opt_u64(input: &Value, key: &str, min: u64, max: u64, tool: &str) -> Result<Option<u64>, String> {
    match input.get(key).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("{tool}: `{key}` must be an integer between {min} and {max}"))?;
            if n < min || n > max {
                return Err(format!("{tool}: `{key}` must be an integer between {min} and {max}"));
            }
            Ok(Some(n))
        }
    }
}

/// Resolve the shared [`BrowserPool`] for an asset tool call. Session/project identifiers are
/// checked first (subagent contexts inherit both even though they use a different tool registry
/// and a different `tool_output_dir`), then the legacy registry/output-dir bindings. Web tool
/// calls (`ctx.traffic.is_some()`) require a shared binding and return an error instead of
/// silently creating an isolated fallback pool; CLI/standalone calls keep the fallback.
pub(crate) fn resolve_shared_pool(
    pool: Option<&Arc<BrowserPool>>,
    ctx: &ToolContext,
    tool: &str,
) -> Result<Arc<BrowserPool>, String> {
    crate::browser::resolve_pool_for_tool_scoped(
        pool,
        ctx.tools.as_ref(),
        &ctx.cwd,
        &ctx.tool_output_dir,
        ctx.session_id.as_deref(),
        ctx.project_id.as_deref(),
        ctx.traffic.is_some(),
    )
    .map_err(|err| format!("{tool}: {err}"))
}

/// Resolve the effective `(project_id, session_id)` for an asset tool call. The caller's
/// `ctx.project_id` / `ctx.session_id` are hard filters: an explicit parameter different from
/// the caller's value is an error (never silently widened).
pub(crate) fn resolve_owner(
    ctx: &ToolContext,
    input: &Value,
    tool: &str,
) -> Result<(Option<String>, Option<String>), String> {
    let caller_project = ctx
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string);
    let caller_session = ctx
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let explicit_project = non_empty_str(input, "project_id");
    let explicit_session = non_empty_str(input, "session_id");
    if let (Some(caller), Some(explicit)) = (caller_project.as_deref(), explicit_project.as_deref())
        && caller != explicit
    {
        return Err(format!(
            "{tool}: project_id `{explicit}` is outside the caller's project scope (caller project `{caller}`)"
        ));
    }
    if let (Some(caller), Some(explicit)) = (caller_session.as_deref(), explicit_session.as_deref())
        && caller != explicit
    {
        return Err(format!(
            "{tool}: session_id `{explicit}` is outside the caller's session scope (caller session `{caller}`)"
        ));
    }
    Ok((
        caller_project.or(explicit_project),
        caller_session.or(explicit_session),
    ))
}

fn validate_string_field(input: &Value, key: &str, tool: &str) -> Result<(), String> {
    if let Some(v) = input.get(key).filter(|v| !v.is_null())
        && !v.is_string()
    {
        return Err(format!("{tool}: `{key}` must be a string"));
    }
    Ok(())
}

fn compact_node(node: &AssetNode) -> Value {
    let sources: Vec<Value> = node
        .sources
        .iter()
        .take(8)
        .map(|s| {
            json!({
                "source": s.source.as_str(),
                "detail": s.detail,
                "queried_at": s.queried_at,
                "summary": s.summary.chars().take(200).collect::<String>(),
            })
        })
        .collect();
    json!({
        "id": node.id,
        "kind": node.kind.as_str(),
        "value": node.value,
        "label": node.label,
        "project_id": node.project_id,
        "session_id": node.session_id,
        "first_seen": node.first_seen,
        "last_seen": node.last_seen,
        "attributes": node.attributes,
        "sources": sources,
        "sources_total": node.sources.len(),
    })
}

// ---------------------------------------------------------------------------
// asset_query
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AssetQueryInput {
    action: String,
    kind: Option<AssetKind>,
    q: Option<String>,
    unassigned: bool,
    limit: usize,
    offset: usize,
}

fn parse_asset_query_input(input: &Value) -> Result<AssetQueryInput, String> {
    let Some(obj) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let action = match obj.get("action") {
        None | Some(Value::Null) => "list".to_string(),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                "list".to_string()
            } else if trimmed == "list" || trimmed == "summary" {
                trimmed
            } else {
                return Err(format!("invalid action `{raw}` (expected list or summary)"));
            }
        }
        Some(_) => return Err("`action` must be a string".to_string()),
    };
    for key in ["kind", "q", "project_id", "session_id"] {
        validate_string_field(input, key, "asset_query").map_err(|e| e.trim_start_matches("asset_query: ").to_string())?;
    }
    let kind = match non_empty_str(input, "kind") {
        None => None,
        Some(raw) => Some(AssetKind::parse(&raw).ok_or_else(|| {
            let allowed: Vec<&str> = AssetKind::ALL.iter().map(|k| k.as_str()).collect();
            format!("invalid `kind` `{raw}` (expected one of: {})", allowed.join(", "))
        })?),
    };
    let unassigned = opt_bool(input, "unassigned", "asset_query")?.unwrap_or(false);
    let limit = opt_u64(input, "limit", 1, 500, "asset_query")?.unwrap_or(100) as usize;
    let offset = opt_u64(input, "offset", 0, 1_000_000, "asset_query")?.unwrap_or(0) as usize;
    Ok(AssetQueryInput {
        action,
        kind,
        q: non_empty_str(input, "q"),
        unassigned,
        limit,
        offset,
    })
}

/// Built-in `asset_query` tool.
pub struct AssetQueryTool {
    pool: Option<Arc<BrowserPool>>,
}

impl Default for AssetQueryTool {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetQueryTool {
    pub fn new() -> Self {
        Self { pool: None }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

fn parse_input_err(msg: String) -> ToolResult {
    let msg = if msg.starts_with("asset_query: ") {
        msg
    } else {
        format!("asset_query: {msg}")
    };
    ToolResult::error(msg)
}

#[async_trait]
impl Tool for AssetQueryTool {
    fn name(&self) -> &str {
        ASSET_QUERY_TOOL_NAME
    }

    fn description(&self) -> &str {
        ASSET_QUERY_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "summary"],
                    "description": "list=资产列表（默认，分页）；summary=各类资产数量统计"
                },
                "kind": {
                    "type": "string",
                    "enum": ["domain", "subdomain", "ip", "port_service", "certificate", "company", "person", "endpoint", "virtual_host", "due_diligence_report"],
                    "description": "按资产类型过滤"
                },
                "q": { "type": "string", "description": "按 value/label 子串过滤（不区分大小写）" },
                "project_id": { "type": "string", "description": "项目过滤（默认取调用者项目；不能与调用者归属不一致）" },
                "session_id": { "type": "string", "description": "会话过滤（默认取调用者会话；不能与调用者归属不一致）" },
                "unassigned": { "type": "boolean", "description": "只返回 project_id 为 null 的资产（优先于 project_id）" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500, "description": "每页数量（默认 100）" },
                "offset": { "type": "integer", "minimum": 0, "description": "分页偏移（默认 0）" }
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
        parse_asset_query_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let args = match parse_asset_query_input(&input) {
            Ok(args) => args,
            Err(msg) => return Ok(parse_input_err(msg)),
        };
        let (project_id, session_id) = match resolve_owner(ctx, &input, "asset_query") {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        if args.unassigned && project_id.is_some() {
            return Ok(ToolResult::error(
                "asset_query: `unassigned=true` cannot be combined with a project scope",
            ));
        }
        let pool = match resolve_shared_pool(self.pool.as_ref(), ctx, ASSET_QUERY_TOOL_NAME) {
            Ok(pool) => pool,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let store = pool.assets_store();
        let content = if args.action == "summary" {
            let summary = store.summary(&AssetScope {
                project_id: if args.unassigned { None } else { project_id.clone() },
                session_id: session_id.clone(),
                unassigned: args.unassigned,
            });
            json!({
                "ok": true,
                "action": "summary",
                "total": summary.total,
                "by_kind": summary.by_kind,
                "project_id": project_id,
                "session_id": session_id,
                "unassigned": args.unassigned,
            })
        } else {
            let filter = AssetFilter {
                kind: args.kind,
                q: args.q.clone(),
                project_id: if args.unassigned { None } else { project_id.clone() },
                session_id: session_id.clone(),
                unassigned: args.unassigned,
                offset: args.offset,
                limit: args.limit,
            };
            let (nodes, total) = store.list(&filter);
            json!({
                "ok": true,
                "action": "list",
                "total": total,
                "offset": args.offset,
                "limit": args.limit,
                "has_more": args.offset.saturating_add(nodes.len()) < total,
                "assets": nodes.iter().map(compact_node).collect::<Vec<_>>(),
            })
        };
        let text = serde_json::to_string(&content).unwrap_or_else(|_| "{}".to_string());
        let total = content["total"].as_u64().unwrap_or(0);
        let summary = format!("asset_query: {total} assets");
        Ok(ToolResult::ok(text).with_summary(summary))
    }
}

// ---------------------------------------------------------------------------
// domain_collect
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DomainCollectInput {
    domain: String,
    sources: Option<Vec<String>>,
    status_probe: Option<bool>,
    whois: Option<bool>,
    timeout_ms: Option<u64>,
}

fn parse_domain_collect_input(input: &Value) -> Result<DomainCollectInput, String> {
    let Some(obj) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let domain = non_empty_str(input, "domain")
        .ok_or_else(|| "`domain` is required (a bare domain such as example.com)".to_string())?;
    let domain = super::domain::normalize_target_domain(&domain)?;
    for key in ["domain", "project_id", "session_id"] {
        validate_string_field(input, key, "domain_collect")
            .map_err(|e| e.trim_start_matches("domain_collect: ").to_string())?;
    }
    let sources = match obj.get("sources").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::Array(items)) => {
            if items.len() > 32 {
                return Err("`sources` accepts at most 32 entries".to_string());
            }
            let mut out = Vec::new();
            for item in items {
                let raw = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "`sources` must be an array of non-empty strings".to_string())?;
                if !out.contains(&raw.to_string()) {
                    out.push(raw.to_string());
                }
            }
            Some(out)
        }
        Some(_) => return Err("`sources` must be an array of strings".to_string()),
    };
    let status_probe = opt_bool(input, "status_probe", "domain_collect")?;
    let whois = opt_bool(input, "whois", "domain_collect")?;
    let timeout_ms = opt_u64(input, "timeout_ms", 1_000, 120_000, "domain_collect")?;
    Ok(DomainCollectInput {
        domain,
        sources,
        status_probe,
        whois,
        timeout_ms,
    })
}

/// Effective authorization scope for an asset tool call: resolve the target
/// project's scope (when the resolved project id names a real project) and the session scope
/// from the session directory, merge them taking the narrower one (same rule as the background
/// task route in `src/assets/http.rs::effective_scope_for_owner` -> `effective_session_scope`),
/// then intersect with the caller's attached scope. With no project/session scope available
/// the caller's existing `ctx.scope()` is kept unchanged. Shared by `domain_collect` and the
/// other asset tools (`domain_brute`, `host_collide`, `port_scan`).
pub(crate) fn domain_collect_scope(
    ctx: &ToolContext,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> Option<Arc<crate::scope::ScopePolicy>> {
    let session_dir = ctx
        .parent_agent
        .as_ref()
        .map(|parent| parent.session_dir.clone())
        .unwrap_or_else(crate::session::default_session_dir);
    let project_scope = project_id
        .and_then(|pid| crate::projects::ProjectStore::open(&session_dir).get(pid))
        .and_then(|project| project.scope);
    let session_scope = session_id
        .and_then(|sid| crate::session_meta::load(&session_dir, sid))
        .and_then(|meta| meta.scope);
    let loaded = crate::web::runner::effective_session_scope(
        session_scope.as_ref(),
        project_scope.as_ref(),
    );
    let caller = ctx.scope().map(|scope| (*scope).clone());
    crate::web::runner::effective_session_scope(loaded.as_ref(), caller.as_ref()).map(Arc::new)
}

/// Built-in `domain_collect` tool.
pub struct DomainCollectTool {
    pool: Option<Arc<BrowserPool>>,
    options: DomainCollectOptions,
    /// `true` when `with_options` injected explicit options (preserve their rate/timeouts);
    /// otherwise the rate limit is re-read from the current config file on every call.
    custom_options: bool,
}

impl Default for DomainCollectTool {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve the current asset request rate limit from the environment / config file. Called on
/// every tool invocation so editing `asset_rate_per_sec` in `settings.json` takes effect without
/// restarting the process (`OXSY_ASSET_RATE_PER_SEC` remains the highest-priority override).
pub(crate) fn resolved_asset_rate_per_sec(cwd: &std::path::Path) -> f64 {
    if let Some(rate) = std::env::var("OXSY_ASSET_RATE_PER_SEC")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        return rate;
    }
    match crate::config::Config::load(cwd) {
        Ok(cfg) if cfg.asset_rate_per_sec > 0 => cfg.asset_rate_per_sec as f64,
        _ => DEFAULT_RATE_LIMIT_PER_SEC,
    }
}

impl DomainCollectTool {
    pub fn new() -> Self {
        Self {
            pool: None,
            options: DomainCollectOptions::default(),
            custom_options: false,
        }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self {
            pool: Some(pool),
            options: DomainCollectOptions::default(),
            custom_options: false,
        }
    }

    /// Test/custom wiring: explicit collection options (mock DNS/CT/Whois endpoints, prober).
    pub fn with_options(mut self, options: DomainCollectOptions) -> Self {
        self.options = options;
        self.custom_options = true;
        self
    }
}

#[async_trait]
impl Tool for DomainCollectTool {
    fn name(&self) -> &str {
        DOMAIN_COLLECT_TOOL_NAME
    }

    fn description(&self) -> &str {
        DOMAIN_COLLECT_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        let mut sources: Vec<String> = default_domain_sources().iter().map(|s| s.id().to_string()).collect();
        for source in registered_domain_sources() {
            if !sources.contains(&source.id().to_string()) {
                sources.push(source.id().to_string());
            }
        }
        json!({
            "type": "object",
            "properties": {
                "domain": { "type": "string", "description": "目标域名（如 example.com，不含协议/路径）" },
                "sources": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": format!("要运行的域名来源 id（默认全部：{}；测绘平台/企业信息等外部来源注册后自动可用）", sources.join(", "))
                },
                "status_probe": { "type": "boolean", "description": "是否对授权范围内的域名发起 HTTP 状态探测（默认 true；范围外域名不会发起直接请求）" },
                "whois": { "type": "boolean", "description": "是否查询 Whois（默认 true）" },
                "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 120000, "description": "单次请求超时毫秒（默认 8000）" },
                "project_id": { "type": "string", "description": "项目归属（默认取调用者项目；不能与调用者归属不一致）" },
                "session_id": { "type": "string", "description": "会话归属（默认取调用者会话；不能与调用者归属不一致）" }
            },
            "required": ["domain"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        // Writes collected domain/subdomain assets to the asset store.
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_domain_collect_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let args = match parse_domain_collect_input(&input) {
            Ok(args) => args,
            Err(msg) => return Ok(ToolResult::error(format!("domain_collect: {msg}"))),
        };
        let (project_id, session_id) = match resolve_owner(ctx, &input, "domain_collect") {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let pool = match resolve_shared_pool(self.pool.as_ref(), ctx, DOMAIN_COLLECT_TOOL_NAME) {
            Ok(pool) => pool,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let mut options = self.options.clone();
        if let Some(sources) = args.sources {
            options.sources = sources;
        }
        if let Some(status_probe) = args.status_probe {
            options.status_probe = status_probe;
        }
        if let Some(whois) = args.whois {
            options.whois = whois;
        }
        if let Some(timeout_ms) = args.timeout_ms {
            options.timeout_ms = timeout_ms;
        }
        let configured_rate = if self.custom_options
            && options.rate_per_sec.is_finite()
            && options.rate_per_sec > 0.0
        {
            options.rate_per_sec
        } else {
            // Re-read the config file on every call (no startup snapshot).
            resolved_asset_rate_per_sec(&ctx.cwd)
        };
        let rate_per_sec = if configured_rate.is_finite() && configured_rate > 0.0 {
            configured_rate
        } else {
            DEFAULT_RATE_LIMIT_PER_SEC
        };
        options.auto_add_dictionary = super::dictionary::auto_add_dictionary_enabled(&ctx.cwd);
        // Keep DomainCollectOptions in sync for downstream reporting.
        options.rate_per_sec = rate_per_sec;
        let scope = domain_collect_scope(ctx, project_id.as_deref(), session_id.as_deref());
        let store = pool.assets_store();
        let source_ctx = DomainSourceContext {
            target_domain: args.domain.clone(),
            project_id,
            session_id,
            scope,
            policy: pool.policy_config(),
            traffic: Some(pool.traffic_store()),
            assets: store,
            query_budget: Arc::new(AtomicUsize::new(options.query_budget.max(1))),
            rate_limiter: Arc::new(RateLimiter::new(rate_per_sec)),
            options,
            cancel_flag: ctx.cancel_flag(),
        };
        match collect_domain_report(&source_ctx).await {
            Ok(mut report) => {
                let total_entries = report.entries.len();
                let accessible = report
                    .entries
                    .iter()
                    .filter(|e| e.status == super::DomainStatus::Accessible)
                    .count();
                let resolved_no_response = report
                    .entries
                    .iter()
                    .filter(|e| e.status == super::DomainStatus::ResolvedNoResponse)
                    .count();
                // Bound the model-facing list; full data is always available via asset_query.
                const MAX_ENTRIES_IN_RESULT: usize = 150;
                if report.entries.len() > MAX_ENTRIES_IN_RESULT {
                    report.entries.truncate(MAX_ENTRIES_IN_RESULT);
                }
                let mut value = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                if total_entries > MAX_ENTRIES_IN_RESULT {
                    value["entries_truncated"] = json!(total_entries - MAX_ENTRIES_IN_RESULT);
                }
                let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
                let summary = format!(
                    "domain_collect: {} · {} domains ({} accessible, {} resolved_no_response)",
                    report.domain, total_entries, accessible, resolved_no_response
                );
                Ok(ToolResult::ok(text).with_summary(summary))
            }
            Err(msg) => Ok(ToolResult::error(format!("domain_collect: {msg}"))
                .with_summary("domain_collect: failed")),
        }
    }
}

/// Convenience helper for future tools/modules: get the shared asset store for a tool call.
pub fn asset_store_for_ctx(
    pool: Option<&Arc<BrowserPool>>,
    ctx: &ToolContext,
) -> Result<Arc<AssetStore>, String> {
    let pool = resolve_shared_pool(pool, ctx, "asset_store")?;
    Ok(pool.assets_store())
}

/// Re-exported for `domain_collect` schema descriptions / external modules.
pub fn known_source_ids() -> Vec<String> {
    let mut ids: Vec<String> = default_domain_sources().iter().map(|s| s.id().to_string()).collect();
    for s in registered_domain_sources() {
        if !ids.contains(&s.id().to_string()) {
            ids.push(s.id().to_string());
        }
    }
    ids
}

// Reference unused imports intentionally kept for external module ergonomics.
#[allow(dead_code)]
fn _source_type_hint(_: AssetSource, _: &Map<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::{AssetDraft, AssetSourceRecord, AssetStoreConfig, DomainCollectOptions};
    use crate::agents::testing::TempDir;
    use crate::browser::BrowserManagerConfig;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use serde_json::Value;
    use std::path::Path;

    fn ctx_for(dir: &Path, project: Option<&str>, session: Option<&str>) -> ToolContext {
        ToolContext {
            caller_id: None,
            session_id: session.map(str::to_string),
            project_id: project.map(str::to_string),
            cwd: dir.to_path_buf(),
            bash_timeout_ms: 5_000,
            max_result_size_chars: 32_000,
            tool_output_dir: dir.join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    fn pool_with_store(dir: &Path, traffic: Arc<TrafficStore>) -> (Arc<BrowserPool>, Arc<AssetStore>) {
        let pool = Arc::new(BrowserPool::new(
            BrowserManagerConfig {
                policy: crate::browser::policy::BrowserPolicyConfig {
                    block_private: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            traffic,
            dir.join("profiles"),
            dir.join("screenshots"),
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(pool.install_assets_store(Arc::clone(&store)));
        (pool, store)
    }

    fn seed(
        store: &AssetStore,
        kind: AssetKind,
        value: &str,
        project: Option<&str>,
        session: Option<&str>,
    ) {
        let mut draft = AssetDraft::new(
            kind,
            value,
            AssetSourceRecord::new(AssetSource::Dns, None::<String>, "seed"),
        );
        draft.project_id = project.map(str::to_string);
        draft.session_id = session.map(str::to_string);
        store.upsert(draft).unwrap();
    }

    #[tokio::test]
    async fn asset_query_filters_and_enforces_caller_ownership() {
        let dir = TempDir::new("asset-query-tool");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let (pool, store) = pool_with_store(dir.path(), traffic);
        seed(&store, AssetKind::Domain, "a.example.test", Some("p1"), Some("s1"));
        seed(&store, AssetKind::Subdomain, "api.example.test", Some("p1"), Some("s1"));
        seed(&store, AssetKind::Domain, "c.example.test", Some("p2"), Some("s2"));

        let tool = AssetQueryTool::with_pool(Arc::clone(&pool));
        let ctx = ctx_for(dir.path(), Some("p1"), Some("s1"));
        let res = tool
            .call(json!({"kind": "domain"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["total"], 1, "{v}");
        assert_eq!(v["assets"][0]["value"], "a.example.test");
        assert_eq!(v["assets"][0]["kind"], "domain");

        let res = tool
            .call(json!({"action": "summary"}), &ctx)
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["total"], 2, "{v}");
        assert_eq!(v["by_kind"]["domain"], 1);
        assert_eq!(v["by_kind"]["subdomain"], 1);

        // Explicit ownership different from the caller's is rejected.
        let res = tool
            .call(json!({"project_id": "p2"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("outside the caller's project scope"), "{}", res.content);
        let res = tool
            .call(json!({"session_id": "s2"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("outside the caller's session scope"), "{}", res.content);
        // unassigned contradicts a caller project scope.
        let res = tool
            .call(json!({"unassigned": true}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("unassigned"), "{}", res.content);

        // Unscoped caller (no project/session) may pass an explicit scope.
        let bare = ctx_for(dir.path(), None, None);
        let res = tool
            .call(json!({"project_id": "p2"}), &bare)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["total"], 1, "{v}");
        assert_eq!(v["assets"][0]["value"], "c.example.test");

        // Invalid kind is a tool error.
        let res = tool.call(json!({"kind": "bogus"}), &ctx).await.unwrap();
        assert!(res.is_error, "{}", res.content);
    }

    /// Minimal DNS responder: A 1.2.3.4 for `api.example.test`, NXDOMAIN otherwise.
    async fn spawn_mock_dns() -> std::net::SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else { break };
                if n < 12 {
                    continue;
                }
                let query = &buf[..n];
                let mut idx = 12usize;
                let mut labels = Vec::new();
                while idx < n && query[idx] != 0 {
                    let len = query[idx] as usize;
                    if idx + 1 + len > n {
                        break;
                    }
                    labels.push(String::from_utf8_lossy(&query[idx + 1..idx + 1 + len]).to_string());
                    idx += 1 + len;
                }
                let qend = (idx + 1 + 4).min(n);
                let qtype = if idx + 1 + 2 <= n {
                    u16::from_be_bytes([query[idx + 1], query[idx + 2]])
                } else {
                    0
                };
                let name = labels.join(".").to_ascii_lowercase();
                let answer = name == "api.example.test" && qtype == 1;
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[0..2]);
                let flags: u16 = if answer { 0x8180 } else { 0x8183 };
                resp.extend_from_slice(&flags.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(if answer { 1u16 } else { 0u16 }).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&query[12..qend]);
                if answer {
                    resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
                    resp.extend_from_slice(&1u16.to_be_bytes()); // A
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[1, 2, 3, 4]);
                }
                let _ = socket.send_to(&resp, peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn resolved_rate_rereads_settings_file_without_restart() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("domain-collect-rate").await;
        if std::env::var_os("OXSY_ASSET_RATE_PER_SEC").is_some() {
            return;
        }
        let dir = TempDir::new("domain-collect-rate");
        let write = |rate: u32| {
            let settings = dir.path().join(".0xsy");
            std::fs::create_dir_all(&settings).unwrap();
            std::fs::write(
                settings.join("settings.json"),
                serde_json::json!({ "asset_rate_per_sec": rate }).to_string(),
            )
            .unwrap();
        };
        write(17);
        assert_eq!(resolved_asset_rate_per_sec(dir.path()), 17.0);
        write(29);
        assert_eq!(resolved_asset_rate_per_sec(dir.path()), 29.0);
    }

    #[tokio::test]
    async fn domain_collect_tool_writes_assets_and_enforces_ownership() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("domain-collect-tool").await;
        let dir = TempDir::new("domain-collect-tool");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        // Seed a captured JS traffic entry for the "existing" source.
        let req = json!({
            "key": "js1", "phase": "request",
            "request": {"method":"GET","url":"https://app.example.test/app.js","headers":{},"timestamp_ms":100}
        });
        let body = r#"fetch("https://api.example.test/v1/users");"#;
        let res = json!({
            "key": "js1", "phase": "response",
            "response": {
                "status": 200, "status_text": "OK",
                "headers": {"Content-Type":"application/javascript"},
                "mime": "application/javascript", "resource_type": "Script",
                "body": body, "body_encoding": "text", "body_truncated": false,
                "encoded_data_length": body.len(),
                "timing": {"duration_ms": 1.0, "ttfb_ms": 0.5}
            }
        });
        assert!(traffic.handle_notification_for_project(&req, Some("s1"), Some("inst"), Some("p1")));
        assert!(traffic.handle_notification_for_project(&res, Some("s1"), Some("inst"), Some("p1")));

        let (pool, store) = pool_with_store(dir.path(), Arc::clone(&traffic));
        let dns = spawn_mock_dns().await;
        let options = DomainCollectOptions {
            sources: vec!["existing".to_string()],
            status_probe: false,
            whois: false,
            timeout_ms: 2000,
            rate_per_sec: 1000.0,
            dns_resolver: Some(dns),
            wildcard_random_label: Some("rand".to_string()),
            ..Default::default()
        };
        let tool = DomainCollectTool::with_pool(Arc::clone(&pool)).with_options(options);
        let ctx = ctx_for(dir.path(), Some("p1"), Some("s1"));
        let res = tool
            .call(json!({"domain": "example.test"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let report: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["domain"], "example.test");
        let domains: Vec<&str> = report["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["domain"].as_str().unwrap())
            .collect();
        assert!(domains.contains(&"example.test"), "{domains:?}");
        assert!(domains.contains(&"api.example.test"), "{domains:?}");
        assert!(report["assets_written"].as_u64().unwrap() >= 2, "{report}");

        let (assets, _) = store.list(&AssetFilter {
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            limit: 50,
            ..Default::default()
        });
        assert!(assets.iter().any(|a| a.kind == AssetKind::Domain && a.value == "example.test"));
        let sub = assets
            .iter()
            .find(|a| a.kind == AssetKind::Subdomain && a.value == "api.example.test")
            .expect("subdomain asset written");
        assert_eq!(sub.sources[0].source, AssetSource::ExistingData);

        // Explicit ownership different from the caller is rejected before any collection.
        let res = tool
            .call(json!({"domain": "example.test", "project_id": "p2"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("outside the caller's project scope"), "{}", res.content);
        let res = tool
            .call(json!({"domain": "example.test", "session_id": "s2"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error && res.content.contains("outside the caller's session scope"), "{}", res.content);
        // Invalid domain is rejected cleanly.
        let res = tool.call(json!({"domain": "https://example.test/path"}), &ctx).await.unwrap();
        assert!(res.is_error, "{}", res.content);
    }

    struct ScopeProbe {
        calls: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl super::super::domain::HttpProber for ScopeProbe {
        async fn probe(
            &self,
            domain: &str,
            _ctx: &super::super::domain::DomainSourceContext,
        ) -> Result<u16, String> {
            self.calls.lock().unwrap().push(domain.to_string());
            Ok(200)
        }
    }

    #[tokio::test]
    async fn domain_collect_explicit_project_loads_project_scope_when_caller_unscoped() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new("domain-collect-explicit-scope").await;
        let dir = TempDir::new("domain-collect-explicit-scope");
        let session_dir = crate::session::default_session_dir();
        let projects = crate::projects::ProjectStore::open(&session_dir);
        let project = projects
            .create(&crate::projects::ProjectInput {
                name: "Scoped Project".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: Some(crate::scope::ScopePolicy {
                    domains: vec!["allowed.test".into()],
                    ..Default::default()
                }),
            })
            .unwrap();

        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let (pool, store) = pool_with_store(dir.path(), Arc::clone(&traffic));
        // Existing endpoint asset -> existing-data source yields api.example.test.
        let mut endpoint = AssetDraft::new(
            AssetKind::Endpoint,
            "https://api.example.test/v1/users",
            AssetSourceRecord::new(AssetSource::JsAnalysis, None::<String>, "seed"),
        );
        endpoint.project_id = Some(project.id.clone());
        endpoint.session_id = None;
        store.upsert(endpoint).unwrap();

        let dns = spawn_mock_dns().await;
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let options = DomainCollectOptions {
            sources: vec!["existing".to_string()],
            status_probe: true,
            whois: false,
            timeout_ms: 2000,
            rate_per_sec: 1000.0,
            dns_resolver: Some(dns),
            wildcard_random_label: Some("rand".to_string()),
            probe: Some(Arc::new(ScopeProbe { calls: Arc::clone(&calls) })),
            ..Default::default()
        };
        let tool = DomainCollectTool::with_pool(Arc::clone(&pool)).with_options(options);
        // Caller has no project/session ownership; it explicitly selects the scoped project.
        let ctx = ctx_for(dir.path(), None, None);
        let res = tool
            .call(
                json!({"domain": "example.test", "project_id": project.id}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let report: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(report["ok"], true, "{report}");
        assert!(
            report["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["domain"] == "api.example.test"),
            "expected candidate entry: {report}"
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "out-of-scope candidate must not be probed with the explicit project's scope: {:?}",
            calls.lock().unwrap()
        );
        let api_entry = report["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["domain"] == "api.example.test")
            .unwrap();
        assert_eq!(api_entry["status"], "dns_only", "{api_entry}");
        // Asset written under the selected project with the probe-skip reason.
        let (assets, _) = store.list(&AssetFilter {
            project_id: Some(project.id.clone()),
            limit: 20,
            ..Default::default()
        });
        let sub = assets
            .iter()
            .find(|a| a.kind == AssetKind::Subdomain && a.value == "api.example.test")
            .expect("subdomain asset written under explicit project");
        assert_eq!(
            sub.attributes.get("probe_skipped").and_then(Value::as_str),
            Some("out_of_scope"),
            "{:?}",
            sub.attributes
        );
        // A caller without a project and without an explicit project id keeps existing behavior
        // (no project scope loaded).
        let res = tool
            .call(json!({"domain": "example.test"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
    }

    #[tokio::test]
    async fn asset_tools_resolve_shared_pool_for_subagent_contexts_and_error_when_unbound() {
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("asset-tool-shared-pool").await;
        let dir = TempDir::new("asset-tool-shared-pool");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let (pool, store) = pool_with_store(dir.path(), Arc::clone(&traffic));
        seed(
            &store,
            AssetKind::Domain,
            "shared.example.test",
            Some("proj-shared-pool"),
            Some("sess-shared-pool"),
        );

        // Mirrors the Web runner: the shared pool is bound to the session/project identifiers.
        crate::browser::bind_pool_to_scope(&pool, Some("sess-shared-pool"), Some("proj-shared-pool"));

        // A subagent gets a different (filtered) ToolRegistry and a different tool_output_dir,
        // but inherits the session/project identifiers and the shared traffic store.
        let child_tools = Arc::new(crate::tools::ToolRegistry::new());
        let mut ctx = ctx_for(dir.path(), Some("proj-shared-pool"), Some("sess-shared-pool"));
        ctx.tools = Some(Arc::clone(&child_tools));
        ctx.tool_output_dir = dir.path().join("subagent-tool-output");
        ctx.traffic = Some(Arc::clone(&traffic));

        // asset_query (no explicit pool) must read the shared pool's asset store.
        let tool = AssetQueryTool::new();
        let res = tool
            .call(json!({"action": "list"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["total"], 1, "{v}");
        assert_eq!(v["assets"][0]["value"], "shared.example.test", "{v}");

        // domain_brute (no explicit pool) writes into the same shared asset store.
        let dns = spawn_mock_dns().await;
        let brute = crate::assets::DomainBruteTool::new().with_options(
            crate::assets::brute::DomainBruteOptions {
                status_probe: false,
                timeout_ms: 2000,
                rate_per_sec: 1000.0,
                dns_resolver: Some(dns),
                wildcard_random_label: Some("rand".into()),
                ..Default::default()
            },
        );
        let res = brute
            .call(
                json!({"domain": "example.test", "sources": ["words"], "words": ["api"]}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let (nodes, total) = store.list(&AssetFilter {
            project_id: Some("proj-shared-pool".into()),
            session_id: Some("sess-shared-pool".into()),
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 2, "domain_brute must write to the shared pool's AssetStore: {nodes:?}");
        assert!(nodes.iter().any(|n| n.kind == AssetKind::Subdomain && n.value == "api.example.test"));

        // port_scan (no explicit pool) resolves the shared pool too and writes there.
        struct NoopNaabu;
        #[async_trait]
        impl super::super::port_scan::NaabuExecutor for NoopNaabu {
            async fn run(
                &self,
                request: super::super::port_scan::NaabuRequest,
            ) -> Result<super::super::port_scan::NaabuOutput, super::super::port_scan::NaabuError> {
                let stdout = match request.kind {
                    // Passive import (Shodan InternetDB) returns port lines; active returns none.
                    super::super::port_scan::NaabuScanKind::Passive => {
                        "{\"ip\":\"10.0.0.5\",\"port\":443}\n".to_string()
                    }
                    super::super::port_scan::NaabuScanKind::Active => String::new(),
                };
                Ok(super::super::port_scan::NaabuOutput { stdout, stderr: String::new() })
            }
        }
        let port_scan = crate::assets::PortScanTool::new().with_executor(Arc::new(NoopNaabu));
        let res = port_scan
            .call(json!({"mode": "import", "targets": ["10.0.0.5"]}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let (nodes, total) = store.list(&AssetFilter {
            kind: Some(AssetKind::PortService),
            project_id: Some("proj-shared-pool".into()),
            session_id: Some("sess-shared-pool".into()),
            limit: 20,
            ..Default::default()
        });
        assert_eq!(total, 1, "port_scan must write to the shared pool's AssetStore: {nodes:?}");

        // Web-mode calls with no bound shared pool return a tool error and never create an
        // isolated fallback pool. No explicit pool on the tools, unknown session/project.
        let mut unbound = ctx_for(dir.path(), Some("proj-unbound"), Some("sess-unbound"));
        unbound.tools = Some(Arc::new(crate::tools::ToolRegistry::new()));
        unbound.tool_output_dir = dir.path().join("unbound-tool-output");
        unbound.traffic = Some(Arc::clone(&traffic));
        let res = AssetQueryTool::new()
            .call(json!({"action": "list"}), &unbound)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("asset_query:") && res.content.contains("not bound"), "{}", res.content);
        let res = crate::assets::DomainBruteTool::new()
            .call(json!({"domain": "example.test"}), &unbound)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("domain_brute:") && res.content.contains("not bound"), "{}", res.content);
        let res = crate::assets::PortScanTool::new()
            .call(json!({"mode": "import", "targets": ["10.0.0.5"]}), &unbound)
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("port_scan:") && res.content.contains("not bound"), "{}", res.content);

        // CLI mode (traffic = None) keeps the legacy fallback pool behavior.
        let mut cli = ctx_for(dir.path(), Some("proj-cli"), Some("sess-cli"));
        cli.tools = Some(Arc::new(crate::tools::ToolRegistry::new()));
        cli.tool_output_dir = dir.path().join("cli-tool-output");
        cli.traffic = None;
        let res = AssetQueryTool::new()
            .call(json!({"action": "summary"}), &cli)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
    }
}

