//! `coverage` — SRC-mode path coverage ledger tool.
//!
//! SRC sessions track every site-map endpoint in a per-session ledger
//! (`<session_dir>/<session_id>.coverage.json`). The main agent claims risk-ordered batches
//! with `action="next"` (atomic `in_progress` claim with a 10-minute lease), workers report
//! per-path results with `action="mark"`, and `action="overview"` reports coverage counts.
//! The tool is rejected in red-team mode.

use crate::browser::{BrowserPool, resolve_pool_for_tool_scoped};
use crate::coverage::{
    self, CoverageFilter, CoverageMarkInput, CoverageRef, CoverageStatus, SessionCoverage,
};
use crate::engagement::EngagementMode;
use crate::sitemap::SiteMapStore;
use crate::sitemap::index::EndpointRecord;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Model-facing tool name.
pub const COVERAGE_TOOL_NAME: &str = "coverage";

const MAX_RESULT_CHARS: usize = 24_000;

/// Serializes ledger load → sync → mutate → save across concurrent tool calls.
static COVERAGE_LOCK: Mutex<()> = Mutex::const_new(());

const ACTIONS: &[&str] = &["overview", "next", "mark", "release", "reset"];

const DESCRIPTION: &str = "SRC-mode path coverage ledger (only available in SRC sessions; red-team sessions get an error). Actions: `overview` — totals (pending/in_progress/clean/suspected/vulnerable/skipped, tested, coverage_percent) and per-site breakdown; `next` — atomically claim a risk-ordered batch of pending paths as `in_progress` (10-minute lease; reclaimed automatically after expiry) with `limit` (1–50, default 20), optional `site`/`prefix`/`include_assets`; `mark` — record results for a batch of paths (`items`: site/method/path/status plus optional verdict/note/traffic_id/traffic_ids/categories); only terminal statuses are accepted (`clean`/`suspected`/`vulnerable`/`skipped`), `clean` and `skipped` require a non-empty note, and `vulnerable`/`suspected` findings must also be recorded with `traffic_annotate`; `release` — return `in_progress` claims to `pending`; `reset` — clear the ledger and rebuild from the site map (main agent only). Every path in the target's site map should end as clean, suspected, vulnerable or skipped with a reason.";

/// Built-in `coverage` tool.
pub struct CoverageTool {
    pool: Option<Arc<BrowserPool>>,
}

impl Default for CoverageTool {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverageTool {
    pub fn new() -> Self {
        Self { pool: None }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

fn non_empty_str(input: &Value, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn check_input(input: &Value) -> Result<(), String> {
    let Some(obj) = input.as_object() else {
        return Err("coverage: input must be a JSON object".to_string());
    };
    let action = obj.get("action").and_then(Value::as_str).unwrap_or("");
    if !ACTIONS.contains(&action) {
        let shown = obj.get("action").map(|v| v.to_string()).unwrap_or_else(|| "null".to_string());
        return Err(format!(
            "coverage: invalid action {shown} (expected one of overview, next, mark, release, reset)"
        ));
    }
    for key in ["site", "prefix"] {
        if let Some(value) = obj.get(key)
            && !value.is_string()
        {
            return Err(format!("coverage: `{key}` must be a string"));
        }
    }
    if let Some(value) = obj.get("limit") {
        let Some(limit) = value.as_u64() else {
            return Err("coverage: `limit` must be an integer between 1 and 50".to_string());
        };
        if !(1..=50).contains(&limit) {
            return Err("coverage: `limit` must be an integer between 1 and 50".to_string());
        }
    }
    if let Some(value) = obj.get("include_assets")
        && !value.is_boolean()
    {
        return Err("coverage: `include_assets` must be a boolean".to_string());
    }
    let items = match obj.get("items") {
        Some(Value::Array(items)) => Some(items),
        Some(_) => return Err("coverage: `items` must be an array".to_string()),
        None => None,
    };
    if matches!(action, "mark" | "release") && items.is_none() {
        return Err(format!("coverage: `items` is required for action `{action}`"));
    }
    if let Some(items) = items {
        if items.len() > 100 {
            return Err("coverage: `items` accepts at most 100 entries".to_string());
        }
        for (index, item) in items.iter().enumerate() {
            let Some(entry) = item.as_object() else {
                return Err(format!("coverage: items[{index}] must be an object"));
            };
            for key in ["site", "path"] {
                let value = entry.get(key).and_then(Value::as_str).unwrap_or("").trim();
                if value.is_empty() {
                    return Err(format!("coverage: items[{index}].{key} is required"));
                }
            }
            for key in ["method", "verdict", "note"] {
                if let Some(value) = entry.get(key)
                    && !value.is_string()
                {
                    return Err(format!("coverage: items[{index}].{key} must be a string"));
                }
            }
            if let Some(value) = entry.get("traffic_id")
                && value.as_u64().is_none()
            {
                return Err(format!("coverage: items[{index}].traffic_id must be a non-negative integer"));
            }
            if let Some(value) = entry.get("traffic_ids") {
                let Some(ids) = value.as_array() else {
                    return Err(format!("coverage: items[{index}].traffic_ids must be an array of integers"));
                };
                if ids.iter().any(|id| id.as_u64().is_none()) {
                    return Err(format!("coverage: items[{index}].traffic_ids must be an array of integers"));
                }
            }
            if let Some(value) = entry.get("categories") {
                let Some(cats) = value.as_array() else {
                    return Err(format!("coverage: items[{index}].categories must be an array of strings"));
                };
                if cats.iter().any(|c| c.as_str().is_none()) {
                    return Err(format!("coverage: items[{index}].categories must be an array of strings"));
                }
            }
            if action == "mark" {
                let Some(raw) = entry.get("status").and_then(Value::as_str) else {
                    return Err(format!("coverage: items[{index}].status is required for `mark`"));
                };
                match CoverageStatus::parse(raw) {
                    Some(CoverageStatus::Clean | CoverageStatus::Suspected | CoverageStatus::Vulnerable | CoverageStatus::Skipped) => {}
                    Some(CoverageStatus::Pending | CoverageStatus::InProgress) => {
                        return Err(format!(
                            "coverage: items[{index}].status `{raw}` is not allowed for `mark` (expected one of clean, suspected, vulnerable, skipped)"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "coverage: items[{index}].status `{raw}` is invalid (expected one of clean, suspected, vulnerable, skipped)"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn persistence_target(ctx: &ToolContext) -> Option<(PathBuf, String)> {
    if let Some(parent) = ctx.parent_agent.as_ref() {
        let session_id = if parent.session_id.trim().is_empty() {
            ctx.session_id.clone().unwrap_or_default()
        } else {
            parent.session_id.clone()
        };
        let session_id = session_id.trim().to_string();
        if !session_id.is_empty() {
            return Some((parent.session_dir.clone(), session_id));
        }
    }
    let session_id = ctx.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
    Some((crate::session::default_session_dir(), session_id.to_string()))
}

fn collect_endpoints(
    store: &SiteMapStore,
    session_id: &str,
    site: Option<&str>,
    project_id: Option<&str>,
) -> Vec<EndpointRecord> {
    if !store.is_enabled() {
        return Vec::new();
    }
    let summaries = store.site_summaries_filtered(None, Some(session_id), site, project_id);
    let mut out = Vec::new();
    for summary in summaries {
        out.extend(store.site_endpoints_snapshot(&summary.site_key));
    }
    out
}

fn bound_json(mut v: Value, array_key: &str) -> String {
    loop {
        let s = serde_json::to_string(&v).unwrap_or_else(|_| "{\"ok\":true}".to_string());
        if s.chars().count() <= MAX_RESULT_CHARS {
            return s;
        }
        let len = v
            .get(array_key)
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);
        if len == 0 {
            return s;
        }
        let new_len = len / 2;
        if let Some(arr) = v.get_mut(array_key).and_then(Value::as_array_mut) {
            arr.truncate(new_len);
        }
        if let Some(obj) = v.as_object_mut() {
            obj.insert("truncated".to_string(), json!(true));
        }
    }
}

fn caller_is_main(ctx: &ToolContext) -> bool {
    let depth = ctx.parent_agent.as_ref().map(|p| p.agent_depth).unwrap_or(0);
    if depth > 0 {
        return false;
    }
    ctx.caller_id
        .as_deref()
        .map(str::trim)
        .is_none_or(|id| id.is_empty() || id == "main")
}

#[async_trait]
impl Tool for CoverageTool {
    fn name(&self) -> &str {
        COVERAGE_TOOL_NAME
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["overview", "next", "mark", "release", "reset"],
                    "description": "Ledger operation: overview (counts/percent), next (claim a batch of pending paths), mark (record per-path results), release (return in_progress claims to pending), reset (clear and rebuild; main agent only)."
                },
                "site": {
                    "type": "string",
                    "description": "Optional site filter (origin or host substring, case-insensitive) for `next`."
                },
                "prefix": {
                    "type": "string",
                    "description": "Optional path prefix filter for `next` (e.g. `/api`)."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "default": 20,
                    "description": "Maximum number of paths to claim in `next` (default 20, max 50)."
                },
                "include_assets": {
                    "type": "boolean",
                    "default": false,
                    "description": "Also claim static-asset paths (js/css/images/fonts) that are skipped by default (default false)."
                },
                "items": {
                    "type": "array",
                    "maxItems": 100,
                    "description": "Batch entries for `mark` (site/method/path/status + optional verdict/note/traffic_id/traffic_ids/categories) or `release` (site/method/path).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "site": { "type": "string", "description": "Site origin (e.g. `https://target.test`)." },
                            "method": { "type": "string", "description": "HTTP method (default GET)." },
                            "path": { "type": "string", "description": "Normalized path (e.g. `/api/user/{id}`)." },
                            "status": {
                                "type": "string",
                                "enum": ["clean", "suspected", "vulnerable", "skipped"],
                                "description": "Terminal coverage status (`mark` only). `clean` and `skipped` require `note`."
                            },
                            "verdict": { "type": "string", "description": "Optional short verdict (e.g. `confirmed`, `not_vulnerable`)." },
                            "note": { "type": "string", "description": "Evidence / conclusion note (required for `clean`; reason for `skipped`)." },
                            "traffic_id": { "type": "integer", "description": "Traffic entry id proving the finding (optional)." },
                            "traffic_ids": {
                                "type": "array",
                                "items": { "type": "integer" },
                                "description": "Additional traffic entry ids."
                            },
                            "categories": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Vulnerability categories tested or found (e.g. `sqli`, `xss`, `idor`)."
                            }
                        },
                        "required": ["site", "path"]
                    }
                }
            },
            "required": ["action"]
        })
    }

    fn is_read_only(&self, input: &Value) -> bool {
        // `overview` only reads the ledger (plus an idempotent site-map sync); every other
        // action mutates claims/results and must remain permission-gated in Plan mode.
        matches!(input.get("action").and_then(Value::as_str), Some("overview"))
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        check_input(input)
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(message) = check_input(&input) {
            return Ok(ToolResult::error(message));
        }
        let mode = ctx.parent_agent.as_ref().map(|p| p.engagement_mode).unwrap_or_default();
        if mode != EngagementMode::Src {
            return Ok(ToolResult::error(
                "coverage: 仅在 SRC 模式下可用（当前为红队模式）",
            ));
        }
        let Some((session_dir, session_id)) = persistence_target(ctx) else {
            return Ok(ToolResult::error(
                "coverage: 无法确定当前会话的持久化目录（缺少 session id）",
            ));
        };
        let action = input.get("action").and_then(Value::as_str).unwrap_or("overview");
        let pool = match resolve_pool_for_tool_scoped(
            self.pool.as_ref(),
            ctx.tools.as_ref(),
            &ctx.cwd,
            &ctx.tool_output_dir,
            ctx.session_id.as_deref(),
            ctx.project_id.as_deref(),
            ctx.traffic.is_some(),
        ) {
            Ok(pool) => pool,
            Err(err) => return Ok(ToolResult::error(format!("coverage: {err}"))),
        };
        let store = pool.sitemap_store();
        let site_filter = non_empty_str(&input, "site");
        // `reset` always rebuilds the whole ledger, so the top-level `site` filter must not
        // shrink the re-sync to one site.
        let sync_site = if action == "reset" { None } else { site_filter.as_deref() };
        let endpoints = collect_endpoints(
            &store,
            &session_id,
            sync_site,
            ctx.project_id.as_deref(),
        );

        let _guard = COVERAGE_LOCK.lock().await;
        let now = crate::session_meta::now_unix_ms();
        let mut cov: SessionCoverage =
            coverage::load_coverage(&session_dir, &session_id).unwrap_or_default();
        let snapshot = cov.clone();
        let caller = ctx
            .caller_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("agent");
        coverage::sync_endpoints(&mut cov, &endpoints);
        // Full snapshots (no site filter) also prune untouched pending entries whose endpoints
        // disappeared from the site map, so coverage can converge.
        if site_filter.is_none() {
            coverage::prune_untouched_pending(&mut cov, &endpoints);
        }

        let (result, summary): (Value, String) = match action {
            "overview" => {
                let mut v = coverage::coverage_overview(&cov);
                let pending = cov.items.iter().filter(|i| i.status == CoverageStatus::Pending).count();
                let in_progress = cov
                    .items
                    .iter()
                    .filter(|i| i.status == CoverageStatus::InProgress)
                    .count();
                let hint = if cov.items.is_empty() {
                    "站点地图暂无端点：先用 browser 或 web_fetch 浏览目标以生成站点地图，再调用 coverage(action=\"next\")。"
                } else if pending > 0 || in_progress > 0 {
                    "下一步：coverage(action=\"next\", limit=10) 领取待测路径；少量/单条路径可直接验证，较大批次再派发 worker；每条结束必须 coverage(action=\"mark\")。"
                } else {
                    "所有路径已处理完毕；请按真实统计汇总覆盖率与漏洞清单（vulnerable/suspected 条目需已 traffic_annotate 入库）。"
                };
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("ok".to_string(), json!(true));
                    obj.insert("mode".to_string(), json!("src"));
                    obj.insert("hint".to_string(), json!(hint));
                }
                let summary = format!(
                    "覆盖率 {}%（{} 已测 / {} 待测）",
                    v["coverage_percent"].as_f64().unwrap_or(0.0),
                    v["tested"].as_u64().unwrap_or(0),
                    pending
                );
                (v, summary)
            }
            "next" => {
                let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(20).clamp(1, 50) as usize;
                let filter = CoverageFilter {
                    site: site_filter.clone(),
                    prefix: non_empty_str(&input, "prefix"),
                    include_assets: input
                        .get("include_assets")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    limit,
                };
                let claimed = coverage::claim_next(&mut cov, &filter, caller, now);
                let total = cov.items.len();
                let render_items = |entries: &[coverage::CoverageItem]| -> Vec<Value> {
                    entries
                        .iter()
                        .map(|item| {
                            let url = item.resolved_url.clone().unwrap_or_else(|| {
                                format!("{}{}", item.site.trim_end_matches('/'), item.path)
                            });
                            json!({
                                "key": item.key,
                                "site": item.site,
                                "method": item.method,
                                "path": item.path,
                                "url": url,
                                "risk": coverage::risk_score(item),
                                "from_js": item.from_js,
                                "from_traffic": item.from_traffic,
                                "param_hints": item.param_hints,
                                "query_keys": item.query_keys,
                            })
                        })
                        .collect()
                };
                // Keep the claimed batch inside the tool result budget: if serializing every
                // claimed path (including the final metadata fields) would overflow, release
                // the excess entries back to their prior state instead of leaving invisible
                // `in_progress` claims behind. The count reported below is always the number
                // actually returned.
                let mut kept = claimed;
                let mut items = render_items(&kept);
                let mut overflow_released = 0usize;
                let probe_hint = "小批路径（约 1~4 条）可直接验证并 coverage(action=\"mark\") 回填；较大批次（约 5~10 条）再派发 worker：每条先看方法/参数/鉴权，做非破坏性 PoC，结束时必须 coverage(action=\"mark\") 回填；发现漏洞同时 traffic_annotate。";
                loop {
                    let pending_now = cov
                        .items
                        .iter()
                        .filter(|i| i.status == CoverageStatus::Pending)
                        .count();
                    let mut probe = json!({
                        "ok": true,
                        "mode": "src",
                        "claimed": kept.len(),
                        "remaining_pending": pending_now,
                        "total": total,
                        "items": items,
                        "hint": probe_hint,
                    });
                    if overflow_released > 0
                        && let Some(obj) = probe.as_object_mut()
                    {
                        obj.insert("omitted_overflow".to_string(), json!(overflow_released));
                    }
                    let chars = serde_json::to_string(&probe).map(|s| s.chars().count()).unwrap_or(0);
                    if chars <= MAX_RESULT_CHARS || kept.is_empty() {
                        break;
                    }
                    if let Some(item) = kept.pop() {
                        let refs = [CoverageRef {
                            site: item.site.clone(),
                            method: item.method.clone(),
                            path: item.path.clone(),
                        }];
                        overflow_released += coverage::release_items(&mut cov, &refs, now);
                    }
                    items.pop();
                }
                let remaining_pending = cov
                    .items
                    .iter()
                    .filter(|i| i.status == CoverageStatus::Pending)
                    .count();
                let claimed_count = kept.len();
                let in_progress = cov
                    .items
                    .iter()
                    .filter(|i| i.status == CoverageStatus::InProgress)
                    .count();
                let hint = if claimed_count == 0 {
                    if total == 0 {
                        "站点地图暂无端点：先用 browser 或 web_fetch 浏览目标以生成站点地图。"
                    } else if overflow_released > 0 {
                        "本批路径过多，超出单次输出预算的领取已全部释放；请用更小的 limit 或 prefix/site 分批领取。"
                    } else if in_progress > 0 {
                        "没有新的待测路径可领取（其余路径已被领取，租约到期后自动回收，或用 coverage(action=\"release\") 释放）。"
                    } else {
                        "没有可领取的待测路径（可能全部已完成，或仅剩默认跳过的静态资源——需要时用 include_assets: true 领取）。"
                    }
                } else {
                    probe_hint
                };
                let mut v = json!({
                    "ok": true,
                    "mode": "src",
                    "claimed": claimed_count,
                    "remaining_pending": remaining_pending,
                    "total": total,
                    "items": items,
                    "hint": hint,
                });
                if overflow_released > 0 {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("omitted_overflow".to_string(), json!(overflow_released));
                    }
                }
                (v, format!("领取 {claimed_count} 条 · 剩余 {remaining_pending}"))
            }
            "mark" => {
                let mut updates = Vec::new();
                for entry in input.get("items").and_then(Value::as_array).into_iter().flatten() {
                    let site = entry.get("site").and_then(Value::as_str).unwrap_or("").trim().to_string();
                    let path = entry.get("path").and_then(Value::as_str).unwrap_or("").trim().to_string();
                    let method = entry.get("method").and_then(Value::as_str).unwrap_or("GET").to_string();
                    let status = entry
                        .get("status")
                        .and_then(Value::as_str)
                        .and_then(CoverageStatus::parse)
                        .unwrap_or(CoverageStatus::Pending);
                    let verdict = entry.get("verdict").and_then(Value::as_str).map(str::to_string);
                    let note = entry.get("note").and_then(Value::as_str).map(str::to_string);
                    let mut traffic_ids: Vec<u64> = Vec::new();
                    if let Some(id) = entry.get("traffic_id").and_then(Value::as_u64) {
                        traffic_ids.push(id);
                    }
                    if let Some(ids) = entry.get("traffic_ids").and_then(Value::as_array) {
                        traffic_ids.extend(ids.iter().filter_map(Value::as_u64));
                    }
                    let categories: Vec<String> = entry
                        .get("categories")
                        .and_then(Value::as_array)
                        .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_string).collect())
                        .unwrap_or_default();
                    updates.push(CoverageMarkInput {
                        site,
                        method,
                        path,
                        status,
                        verdict,
                        note,
                        traffic_ids,
                        categories,
                    });
                }
                let results = coverage::mark_items(&mut cov, &updates, caller, now);
                let updated = results.iter().filter(|r| r.ok).count();
                let failed = results.len() - updated;
                let v = json!({
                    "ok": true,
                    "mode": "src",
                    "updated": updated,
                    "failed": failed,
                    "results": results,
                    "hint": "vulnerable/suspected 条目必须用 traffic_annotate 入库（traffic_id 或 url+method）；clean 必须写 note；skipped 需写原因。",
                });
                (v, format!("已回填 {updated} 条 · 失败 {failed}"))
            }
            "release" => {
                let refs: Vec<CoverageRef> = input
                    .get("items")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|entry| CoverageRef {
                        site: entry.get("site").and_then(Value::as_str).unwrap_or("").trim().to_string(),
                        method: entry.get("method").and_then(Value::as_str).unwrap_or("GET").to_string(),
                        path: entry.get("path").and_then(Value::as_str).unwrap_or("").trim().to_string(),
                    })
                    .collect();
                let released = coverage::release_items(&mut cov, &refs, now);
                let v = json!({
                    "ok": true,
                    "mode": "src",
                    "released": released,
                    "hint": "已释放的路径回到 pending，可再次被 coverage(action=\"next\") 领取。",
                });
                (v, format!("已释放 {released} 条"))
            }
            "reset" => {
                if !caller_is_main(ctx) {
                    return Ok(ToolResult::error("coverage: `reset` 仅主 Agent 可用"));
                }
                coverage::reset_items(&mut cov, now);
                coverage::sync_endpoints(&mut cov, &endpoints);
                let v = json!({
                    "ok": true,
                    "mode": "src",
                    "reset": true,
                    "total": cov.items.len(),
                    "hint": "台账已清空并按当前站点地图重建；可用 coverage(action=\"next\") 重新领取。",
                });
                (v, format!("已重置 · 共 {} 条", cov.items.len()))
            }
            _ => unreachable!("action validated by check_input"),
        };

        if cov != snapshot {
            let saved = {
                // Serialize with session deletion and skip recreating an orphan ledger when the
                // session was removed while this tool call was in flight.
                let _meta_guard = crate::web::lock_meta_io();
                if crate::session::session_looks_deleted(&session_dir, &session_id) {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "session has been deleted",
                    ))
                } else {
                    coverage::save_coverage(&session_dir, &session_id, &cov)
                }
            };
            if let Err(err) = saved {
                tracing::warn!(session_id = %session_id, %err, "failed to persist session coverage ledger");
                return Ok(ToolResult::error(format!(
                    "coverage: 台账保存失败（{err}）；本次 {action} 结果未落盘，请检查会话目录权限/磁盘后重试"
                )));
            }
        }
        let array_key = match action {
            "overview" => "sites",
            "mark" => "results",
            _ => "items",
        };
        // `next` already enforces the output budget by releasing excess claims and counting
        // only the returned items; generic truncation would drop items without releasing them.
        let content = if action == "next" {
            serde_json::to_string(&result).unwrap_or_else(|_| "{\"ok\":true}".to_string())
        } else {
            bound_json(result, array_key)
        };
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::AgentRegistry;
    use crate::agents::testing::{ScriptedProvider, TempDir, parent_context};
    use crate::browser::BrowserManagerConfig;
    use crate::engagement::EngagementMode;
    use crate::traffic::{TrafficConfig, TrafficFilter, TrafficState, TrafficStore};
    use crate::tools::ToolRegistry;
    use serde_json::{Value, json};
    use std::path::Path;

    fn ingest_complete(
        traffic: &TrafficStore,
        store: &SiteMapStore,
        session: &str,
        method: &str,
        url: &str,
        key: &str,
    ) {
        let req = json!({
            "key": key,
            "phase": "request",
            "tab_id": "t1",
            "request": {
                "method": method,
                "url": url,
                "headers": {},
                "body": "",
                "body_encoding": "text",
                "timestamp_ms": 1000
            }
        });
        let res = json!({
            "key": key,
            "phase": "response",
            "tab_id": "t1",
            "response": {
                "status": 200,
                "status_text": "OK",
                "headers": { "Content-Type": "application/json" },
                "mime": "application/json",
                "resource_type": "XHR",
                "body": "{}",
                "body_encoding": "text",
                "body_truncated": false,
                "encoded_data_length": 2,
                "timing": { "duration_ms": 5.0, "ttfb_ms": 2.0 }
            }
        });
        assert!(traffic.handle_notification_for_project(&req, Some(session), Some("inst"), None));
        assert!(traffic.handle_notification_for_project(&res, Some(session), Some("inst"), None));
        let id = traffic
            .query(&TrafficFilter { limit: 100, ..TrafficFilter::default() })
            .into_iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("traffic key {key} not found"))
            .id;
        let detail = traffic.get(id).expect("traffic detail");
        assert_eq!(detail.summary.state, TrafficState::Complete);
        store.ingest_detail(&detail);
    }

    fn pool_for(dir: &Path, traffic: Arc<TrafficStore>) -> Arc<BrowserPool> {
        Arc::new(BrowserPool::new(
            BrowserManagerConfig::default(),
            traffic,
            dir.join("profiles"),
            dir.join("screenshots"),
        ))
    }

    fn parent_ctx(
        dir: &Path,
        session: &str,
        mode: EngagementMode,
        depth: u32,
        caller: &str,
    ) -> ToolContext {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir, None);
        let mut ctx = parent_context(provider, ToolRegistry::new(), dir, agents);
        ctx.engagement_mode = mode;
        ctx.agent_depth = depth;
        ctx.caller_id = caller.to_string();
        ctx.session_id = session.to_string();
        ctx.tool_ctx.session_id = Some(session.to_string());
        ctx.session_dir = dir.join("sessions");
        let mut tool_ctx = ctx.execution_env().tool_ctx;
        tool_ctx.tool_output_dir = dir.join("tool-output");
        tool_ctx
    }

    #[test]
    fn coverage_tool_schema_and_flags() {
        let tool = CoverageTool::new();
        assert_eq!(tool.name(), COVERAGE_TOOL_NAME);
        let input = json!({});
        assert!(!tool.is_read_only(&input));
        assert!(tool.is_read_only(&json!({"action": "overview"})), "overview is read-only");
        assert!(!tool.is_read_only(&json!({"action": "next"})));
        assert!(!tool.is_read_only(&json!({"action": "mark"})));
        assert!(!tool.is_concurrency_safe(&input));
        assert!(!tool.should_defer());
        assert!(tool.description().contains("SRC"));
        assert!(tool.description().contains("traffic_annotate"));
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["overview", "next", "mark", "release", "reset"])
        );
        assert_eq!(schema["properties"]["items"]["type"], "array");
        assert_eq!(schema["properties"]["limit"]["maximum"], 50);
    }

    #[tokio::test]
    async fn coverage_tool_src_workflow_and_guards() {
        let dir = TempDir::new("coverage-tool");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic.clone());
        let store = pool.sitemap_store();
        let session = "cov-session-1";
        ingest_complete(&traffic, &store, session, "POST", "https://a.test/api/admin/delete", "k1");
        ingest_complete(&traffic, &store, session, "GET", "https://a.test/about", "k2");
        ingest_complete(&traffic, &store, session, "GET", "https://a.test/api/user", "k3");

        let tool = CoverageTool::with_pool(pool.clone());

        // Red-team mode rejects coverage.
        let red = parent_ctx(dir.path(), session, EngagementMode::RedTeam, 0, "main");
        let res = tool.call(json!({"action": "overview"}), &red).await.unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("SRC"), "{}", res.content);

        let main = parent_ctx(dir.path(), session, EngagementMode::Src, 0, "main");
        let worker = parent_ctx(dir.path(), session, EngagementMode::Src, 1, "a-worker");

        // Input validation.
        let bad = tool.call(json!({"action": "bogus"}), &main).await.unwrap();
        assert!(bad.is_error, "{}", bad.content);
        let bad = tool
            .call(
                json!({"action": "mark", "items": [{"site": "https://a.test", "path": "/x"}]}),
                &main,
            )
            .await
            .unwrap();
        assert!(bad.is_error, "{}", bad.content);
        assert!(bad.content.contains("status"), "{}", bad.content);

        // Overview seeds the ledger from the site map.
        let ov = tool.call(json!({"action": "overview"}), &main).await.unwrap();
        assert!(!ov.is_error, "{}", ov.content);
        let v: Value = serde_json::from_str(&ov.content).unwrap();
        assert_eq!(v["mode"], "src");
        assert_eq!(v["total"], 3, "{}", ov.content);
        assert_eq!(v["pending"], 3);

        // `next` claims a risk-ordered batch and never hands out the same path twice.
        let first = tool.call(json!({"action": "next", "limit": 2}), &worker).await.unwrap();
        assert!(!first.is_error, "{}", first.content);
        let v: Value = serde_json::from_str(&first.content).unwrap();
        assert_eq!(v["claimed"], 2, "{}", first.content);
        assert_eq!(v["remaining_pending"], 1);
        assert_eq!(v["items"][0]["path"], "/api/admin/delete");
        let claimed_paths: Vec<String> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["path"].as_str().unwrap().to_string())
            .collect();
        let second = tool.call(json!({"action": "next", "limit": 5}), &worker).await.unwrap();
        let v2: Value = serde_json::from_str(&second.content).unwrap();
        assert_eq!(v2["claimed"], 1, "{}", second.content);
        let p2 = v2["items"][0]["path"].as_str().unwrap().to_string();
        assert!(!claimed_paths.contains(&p2), "no duplicate claim: {claimed_paths:?} vs {p2}");
        let third = tool.call(json!({"action": "next", "limit": 5}), &worker).await.unwrap();
        let v3: Value = serde_json::from_str(&third.content).unwrap();
        assert_eq!(v3["claimed"], 0, "{}", third.content);

        // mark: clean without note fails; vulnerable records traffic id and hints traffic_annotate.
        let mark = tool
            .call(
                json!({"action": "mark", "items": [
                    {"site": "https://a.test", "method": "GET", "path": "/about", "status": "clean"},
                    {"site": "https://a.test", "method": "POST", "path": "/api/admin/delete", "status": "vulnerable", "verdict": "confirmed", "note": "sql injection", "traffic_id": 42, "categories": ["sqli"]}
                ]}),
                &worker,
            )
            .await
            .unwrap();
        assert!(!mark.is_error, "{}", mark.content);
        let v: Value = serde_json::from_str(&mark.content).unwrap();
        assert_eq!(v["updated"], 1, "{}", mark.content);
        assert_eq!(v["failed"], 1);
        assert_eq!(v["results"][0]["ok"], false);
        assert!(v["results"][0]["message"].as_str().unwrap().contains("note"));
        assert_eq!(v["results"][1]["ok"], true);
        assert!(v["results"][1]["message"].as_str().unwrap().contains("traffic_annotate"));

        let mark = tool
            .call(
                json!({"action": "mark", "items": [
                    {"site": "https://a.test", "method": "GET", "path": "/about", "status": "clean", "note": "no injection on q"}
                ]}),
                &worker,
            )
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&mark.content).unwrap();
        assert_eq!(v["updated"], 1, "{}", mark.content);

        let mark = tool
            .call(
                json!({"action": "mark", "items": [
                    {"site": "https://a.test", "method": "GET", "path": "/api/user", "status": "skipped", "note": "requires admin session"}
                ]}),
                &worker,
            )
            .await
            .unwrap();
        assert!(!mark.is_error, "{}", mark.content);

        let ov = tool.call(json!({"action": "overview"}), &main).await.unwrap();
        let v: Value = serde_json::from_str(&ov.content).unwrap();
        assert_eq!(v["pending"], 0, "{}", ov.content);
        assert_eq!(v["in_progress"], 0);
        assert_eq!(v["clean"], 1);
        assert_eq!(v["vulnerable"], 1);
        assert_eq!(v["skipped"], 1);
        assert_eq!(v["tested"], 2);
        assert_eq!(v["coverage_percent"], 100.0);

        // The ledger is persisted per session with the vulnerable record.
        let cov = crate::coverage::load_coverage(&dir.path().join("sessions"), session)
            .expect("ledger persisted");
        let vuln = cov.items.iter().find(|i| i.path == "/api/admin/delete").unwrap();
        assert_eq!(vuln.status, CoverageStatus::Vulnerable);
        assert!(vuln.traffic_ids.contains(&42), "traffic id recorded: {:?}", vuln.traffic_ids);
        assert_eq!(vuln.categories, vec!["sqli".to_string()]);
        assert!(vuln.claimed_by.is_none());

        // A newly discovered path is synced in, claimed by `next`, and released by `release`.
        ingest_complete(&traffic, &store, session, "GET", "https://a.test/api/release-me", "k4");
        let next = tool.call(json!({"action": "next", "limit": 5}), &worker).await.unwrap();
        let v: Value = serde_json::from_str(&next.content).unwrap();
        assert_eq!(v["claimed"], 1, "{}", next.content);
        assert_eq!(v["items"][0]["path"], "/api/release-me");
        let rel = tool
            .call(
                json!({"action": "release", "items": [{"site": "https://a.test", "method": "GET", "path": "/api/release-me"}]}),
                &worker,
            )
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&rel.content).unwrap();
        assert_eq!(v["released"], 1, "{}", rel.content);
        let ov = tool.call(json!({"action": "overview"}), &main).await.unwrap();
        let v: Value = serde_json::from_str(&ov.content).unwrap();
        assert_eq!(v["pending"], 1, "{}", ov.content);
        assert_eq!(v["in_progress"], 0);

        // reset is main-agent only and rebuilds the ledger from the site map.
        let denied = tool.call(json!({"action": "reset"}), &worker).await.unwrap();
        assert!(denied.is_error, "{}", denied.content);
        let reset = tool.call(json!({"action": "reset"}), &main).await.unwrap();
        assert!(!reset.is_error, "{}", reset.content);
        let v: Value = serde_json::from_str(&reset.content).unwrap();
        assert_eq!(v["reset"], true);
        assert_eq!(v["total"], 4);
        let ov = tool.call(json!({"action": "overview"}), &main).await.unwrap();
        let v: Value = serde_json::from_str(&ov.content).unwrap();
        assert_eq!(v["pending"], 4);
        assert_eq!(v["vulnerable"], 0);

        // Session isolation: another session has its own ledger.
        let other_session = "cov-session-2";
        ingest_complete(&traffic, &store, other_session, "GET", "https://b.test/only", "k5");
        let other = parent_ctx(dir.path(), other_session, EngagementMode::Src, 0, "main");
        let ov = tool.call(json!({"action": "overview"}), &other).await.unwrap();
        let v: Value = serde_json::from_str(&ov.content).unwrap();
        assert_eq!(v["total"], 1, "{}", ov.content);
        assert_eq!(v["pending"], 1);
        let first_ov = tool.call(json!({"action": "overview"}), &main).await.unwrap();
        let v: Value = serde_json::from_str(&first_ov.content).unwrap();
        assert_eq!(v["total"], 4);
    }

    #[tokio::test]
    async fn coverage_tool_next_releases_overflow_claims_and_reports_returned_count() {
        let dir = TempDir::new("coverage-tool-budget");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic);
        let tool = CoverageTool::with_pool(pool);
        let session = "cov-session-budget";
        let sessions = dir.path().join("sessions");
        let mut cov = SessionCoverage::default();
        for i in 0..20 {
            let path = format!("/api/{i:03}/{}", "a".repeat(1700));
            let key = coverage::coverage_key("https://budget.test", "GET", &path);
            cov.items.push(coverage::CoverageItem {
                key,
                site: "https://budget.test".into(),
                method: "GET".into(),
                path,
                ..coverage::CoverageItem::default()
            });
        }
        coverage::save_coverage(&sessions, session, &cov).unwrap();

        let main = parent_ctx(dir.path(), session, EngagementMode::Src, 0, "main");
        let res = tool.call(json!({"action": "next", "limit": 20}), &main).await.unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(res.content.chars().count() <= MAX_RESULT_CHARS, "result must stay within budget");
        let v: Value = serde_json::from_str(&res.content).unwrap();
        let claimed = v["claimed"].as_u64().unwrap() as usize;
        let returned = v["items"].as_array().unwrap().len();
        let omitted = v["omitted_overflow"].as_u64().unwrap_or(0) as usize;
        assert!(omitted > 0, "overflow entries must be released: {}", res.content);
        assert_eq!(claimed, returned, "claimed count must equal returned items");
        assert_eq!(claimed + omitted, 20);
        assert_eq!(v["total"], 20);

        // The released entries are back to pending, not stuck as invisible in_progress leases.
        let stored = coverage::load_coverage(&sessions, session).unwrap();
        let in_progress = stored.items.iter().filter(|i| i.status == CoverageStatus::InProgress).count();
        let pending = stored.items.iter().filter(|i| i.status == CoverageStatus::Pending).count();
        assert_eq!(in_progress, claimed);
        assert_eq!(pending, 20 - claimed);
        assert!(stored.items.iter().all(|i| matches!(i.status, CoverageStatus::InProgress | CoverageStatus::Pending)));
    }

    #[tokio::test]
    async fn coverage_tool_rejects_non_terminal_mark_and_reset_ignores_site_filter() {
        let dir = TempDir::new("coverage-tool-guards");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic.clone());
        let store = pool.sitemap_store();
        let session = "cov-session-guards";
        ingest_complete(&traffic, &store, session, "GET", "https://a.test/one", "g1");
        ingest_complete(&traffic, &store, session, "GET", "https://b.test/two", "g2");

        let tool = CoverageTool::with_pool(pool.clone());
        let main = parent_ctx(dir.path(), session, EngagementMode::Src, 0, "main");
        let worker = parent_ctx(dir.path(), session, EngagementMode::Src, 1, "a-worker");

        // `mark` only accepts terminal statuses.
        let bad = tool
            .call(
                json!({"action": "mark", "items": [{"site": "https://a.test", "method": "GET", "path": "/one", "status": "in_progress"}]}),
                &worker,
            )
            .await
            .unwrap();
        assert!(bad.is_error, "{}", bad.content);
        assert!(bad.content.contains("not allowed"), "{}", bad.content);

        // `skipped` without a note is reported as a failed item (not silently accepted).
        let skipped = tool
            .call(
                json!({"action": "mark", "items": [{"site": "https://a.test", "method": "GET", "path": "/one", "status": "skipped"}]}),
                &worker,
            )
            .await
            .unwrap();
        assert!(!skipped.is_error, "{}", skipped.content);
        let v: Value = serde_json::from_str(&skipped.content).unwrap();
        assert_eq!(v["updated"], 0, "{}", skipped.content);
        assert_eq!(v["failed"], 1);
        assert!(v["results"][0]["message"].as_str().unwrap().contains("skipped"));

        // `reset` ignores the top-level `site` filter and rebuilds every site.
        let reset = tool
            .call(json!({"action": "reset", "site": "https://a.test"}), &main)
            .await
            .unwrap();
        assert!(!reset.is_error, "{}", reset.content);
        let v: Value = serde_json::from_str(&reset.content).unwrap();
        assert_eq!(v["total"], 2, "reset must rebuild both sites: {}", reset.content);
        let ov = tool.call(json!({"action": "overview"}), &main).await.unwrap();
        let v: Value = serde_json::from_str(&ov.content).unwrap();
        assert_eq!(v["total"], 2, "{}", ov.content);
        assert_eq!(v["pending"], 2);
    }
}
