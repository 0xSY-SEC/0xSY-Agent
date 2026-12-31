//! `js_analyze` — the 25th built-in tool: JS attack-surface intelligence extraction.
//!
//! Three source kinds are supported:
//! - captured traffic (`traffic_id(s)` and the current session/project's `Script` entries),
//! - local directories inside `ctx.cwd` (recursive `*.js`, symlink-safe),
//! - remote pages / script URLs (fetched through the URL/SSRF policy and the project scope
//!   on every redirect hop, with a 5 MiB cap and chunk follow-up).
//!
//! Analysis is delegated to [`crate::jsintel`] (`analyze_source` + `merge_reports`). When
//! `persist` is enabled the tool writes:
//! - endpoints to the shared [`crate::sitemap::SiteMapStore`] via `ingest_script_source`;
//! - merged intel to the session blackboard under `intel:tech-stack`, `intel:secrets`,
//!   `intel:config` and `intel:subdomains` (only masked secrets are ever stored);
//! - discovered domains/subdomains to the session topology (main agent only).
//!
//! The model-facing result is a compact JSON summary (<= 8 KiB target) that never contains
//! raw secret values.

use crate::assets::{AssetDraft, AssetKind, AssetSource, AssetSourceRecord, now_unix_ms};
use crate::blackboard::{self, Blackboard, BlackboardKind, BlackboardPost};
use crate::browser::policy::{BrowserPolicyConfig, canonicalize_url};
use crate::browser::{BrowserPool, resolve_pool_for_tool_scoped};
use crate::core::events::AgentEvent;
use crate::fetch::http::{CHROME_UA, decode_text, redact_url};
use crate::jsintel::eval::{category_tag, extract_chunk_urls};
use crate::jsintel::{
    ConfigBlock, DomainIntel, IntelEndpoint, JsIntelReport, SecretCandidate, TechStackReport,
    analyze_source, merge_reports,
};
use crate::sitemap::normalize::{host_of, origin_of};
use crate::sitemap::{ScriptSourceInput, SiteMapStore};
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use crate::tools::traffic::entry_accessible_in_session;
use crate::topology::{
    self, SessionTopology, TopologyNode, TopologyNodeKind, TopologyNodeStatus,
};
use crate::traffic::{
    BodyEncoding, TrafficDetail, TrafficFilter, base64_decode, is_script_mime,
};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::stream::{self, StreamExt};
use reqwest::header::{ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, LOCATION, USER_AGENT};
use regex::Regex;
use scraper::{Html, Selector};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use url::Url;

/// Model-facing tool name.
pub const JS_ANALYZE_TOOL_NAME: &str = "js_analyze";

const DESCRIPTION: &str = "JS 攻击面情报提取：从已抓包 JS、目标 URL 或本地目录提取 API 端点（含 baseURL 拼接与语义分类）、框架/后端/WAF 指纹、硬编码凭据候选（掩码）与配置对象。端点写入路径图（site_map 可查），情报写入会话黑板（intel:* key）。";

const ACTIONS: &[&str] = &[
    "analyze",
    "extract_endpoints",
    "secrets",
    "fingerprints",
    "chunks",
    "favicon_hash",
    // Batch entry-page mode: fetch each entry page, then its referenced JS bundles, analyze
    // them, and write results to both the sitemap and the asset data layer.
    "batch",
];

const MAX_SCRIPTS_DEFAULT: usize = 40;
const MAX_SCRIPTS_HARD: usize = 100;
const MAX_BYTES_DEFAULT: usize = 5 * 1024 * 1024;
const MAX_BYTES_MIN: usize = 1024;
const MAX_BYTES_HARD: usize = 5 * 1024 * 1024;
const TIMEOUT_MS_DEFAULT: u64 = 25_000;
const TIMEOUT_MS_MIN: u64 = 1_000;
const TIMEOUT_MS_MAX: u64 = 120_000;
const MAX_CHUNK_FETCH: usize = 30;
const FETCH_CONCURRENCY: usize = 4;
const MAX_EXTERNAL_SCRIPTS_PER_PAGE: usize = 80;
const MAX_CAPTURED_QUERY: usize = 500;
const MAX_COLLECTED_CAPTURED: usize = 200;
const MAX_TRAFFIC_FINGERPRINT_SAMPLES: usize = 50;
const MAX_FAVICON_BYTES: usize = 1024 * 1024;
const MAX_HTTP_REDIRECTS: usize = 10;
const BLACKBOARD_BUDGET_CHARS: usize = 18_000;
const RESULT_TARGET_CHARS: usize = 8_192;
const LOCAL_ORIGIN_PREFIX: &str = "https://local.invalid";

const SECRETS_KEY: &str = "intel:secrets";
const CONFIG_KEY: &str = "intel:config";
const SUBDOMAINS_KEY: &str = "intel:subdomains";
const TECH_KEY: &str = "intel:tech-stack";

const SENSITIVE_COMPONENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".0xsy",
    ".git",
];

/// Built-in `js_analyze` tool.
pub struct JsAnalyzeTool {
    pool: Option<Arc<BrowserPool>>,
}

impl Default for JsAnalyzeTool {
    fn default() -> Self {
        Self::new()
    }
}

impl JsAnalyzeTool {
    pub fn new() -> Self {
        Self { pool: None }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool) }
    }
}

// ---------------------------------------------------------------------------
// Input parsing / validation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AnalyzeInput {
    action: String,
    url: Option<String>,
    /// Additional entry pages for `action="batch"` (each page's referenced JS is fetched and
    /// analyzed; max 10 pages).
    urls: Vec<String>,
    script_url: Option<String>,
    use_captured_js: bool,
    include_unassigned: bool,
    traffic_ids: Vec<u64>,
    dir: Option<String>,
    fetch_missing_chunks: bool,
    max_scripts: usize,
    max_bytes: usize,
    timeout_ms: u64,
    persist: bool,
}

fn opt_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(other) => Err(format!("`{key}` must be a string, got {other}")),
    }
}

fn opt_bool(obj: &Map<String, Value>, key: &str, default: bool) -> Result<bool, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => Err(format!("`{key}` must be a boolean, got {other}")),
    }
}

fn opt_u64(
    obj: &Map<String, Value>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let n = value
                .as_u64()
                .ok_or_else(|| format!("`{key}` must be an integer between {min} and {max}"))?;
            if n < min || n > max {
                return Err(format!("`{key}` must be an integer between {min} and {max}"));
            }
            Ok(n)
        }
    }
}

fn parse_input(input: &Value) -> Result<AnalyzeInput, String> {
    let Some(obj) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let action = match obj.get("action") {
        None | Some(Value::Null) => "analyze".to_string(),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                "analyze".to_string()
            } else if ACTIONS.contains(&trimmed.as_str()) {
                trimmed
            } else {
                return Err(format!(
                    "invalid action `{}` (expected one of {})",
                    raw.trim(),
                    ACTIONS.join(", ")
                ));
            }
        }
        Some(other) => return Err(format!("`action` must be a string, got {other}")),
    };
    let url = opt_string(obj, "url")?;
    let script_url = opt_string(obj, "script_url")?;
    let mut urls: Vec<String> = Vec::new();
    if let Some(value) = obj.get("urls").filter(|v| !v.is_null()) {
        let Some(arr) = value.as_array() else {
            return Err("`urls` must be an array of http(s) URLs".to_string());
        };
        if arr.len() > 10 {
            return Err("`urls` accepts at most 10 entry pages".to_string());
        }
        for item in arr {
            let raw = item
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "`urls` must be an array of http(s) URLs".to_string())?;
            let parsed = Url::parse(raw)
                .map_err(|e| format!("`urls` entry is not a valid URL: {e}"))?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err("`urls` entries must be http(s) URLs".to_string());
            }
            if !urls.iter().any(|u| u == raw) {
                urls.push(raw.to_string());
            }
        }
    }
    for (key, value) in [("url", &url), ("script_url", &script_url)] {
        if let Some(raw) = value {
            let parsed = Url::parse(raw)
                .map_err(|e| format!("`{key}` is not a valid URL: {e}"))?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(format!("`{key}` must be an http(s) URL"));
            }
        }
    }
    // Batch mode starts from explicit entry pages; captured-JS inclusion defaults off unless the
    // caller explicitly asks for it.
    let use_captured_js = match obj.get("use_captured_js").filter(|v| !v.is_null()) {
        Some(_) => opt_bool(obj, "use_captured_js", true)?,
        None => action != "batch",
    };
    let include_unassigned = opt_bool(obj, "include_unassigned", false)?;
    let fetch_missing_chunks = opt_bool(obj, "fetch_missing_chunks", true)?;
    let persist = opt_bool(obj, "persist", true)?;
    let dir = opt_string(obj, "dir")?;
    let max_scripts = opt_u64(
        obj,
        "max_scripts",
        MAX_SCRIPTS_DEFAULT as u64,
        1,
        MAX_SCRIPTS_HARD as u64,
    )? as usize;
    let max_bytes = opt_u64(
        obj,
        "max_bytes",
        MAX_BYTES_DEFAULT as u64,
        MAX_BYTES_MIN as u64,
        MAX_BYTES_HARD as u64,
    )? as usize;
    let timeout_ms = opt_u64(
        obj,
        "timeout_ms",
        TIMEOUT_MS_DEFAULT,
        TIMEOUT_MS_MIN,
        TIMEOUT_MS_MAX,
    )?;

    let mut traffic_ids: Vec<u64> = Vec::new();
    if let Some(value) = obj.get("traffic_id").filter(|v| !v.is_null()) {
        let id = value
            .as_u64()
            .ok_or_else(|| "`traffic_id` must be a non-negative integer".to_string())?;
        if !traffic_ids.contains(&id) {
            traffic_ids.push(id);
        }
    }
    if let Some(value) = obj.get("traffic_ids").filter(|v| !v.is_null()) {
        let Some(arr) = value.as_array() else {
            return Err("`traffic_ids` must be an array of non-negative integers".to_string());
        };
        if arr.len() > 100 {
            return Err("`traffic_ids` accepts at most 100 entries".to_string());
        }
        for item in arr {
            let id = item
                .as_u64()
                .ok_or_else(|| "`traffic_ids` must be an array of non-negative integers".to_string())?;
            if !traffic_ids.contains(&id) {
                traffic_ids.push(id);
            }
        }
    }

    if action == "favicon_hash" && url.is_none() && script_url.is_none() {
        return Err("`favicon_hash` requires `url` (or `script_url`)".to_string());
    }
    if action == "batch" && url.is_none() && urls.is_empty() {
        return Err("`batch` requires `url` or `urls` (one or more entry pages)".to_string());
    }
    if action != "favicon_hash"
        && !use_captured_js
        && url.is_none()
        && urls.is_empty()
        && script_url.is_none()
        && dir.is_none()
        && traffic_ids.is_empty()
    {
        return Err(
            "no JS source specified: pass `url`, `urls`, `script_url`, `dir`, `traffic_id(s)` or keep `use_captured_js` enabled"
                .to_string(),
        );
    }

    Ok(AnalyzeInput {
        action,
        url,
        urls,
        script_url,
        use_captured_js,
        include_unassigned,
        traffic_ids,
        dir,
        fetch_missing_chunks,
        max_scripts,
        max_bytes,
        timeout_ms,
        persist,
    })
}

// ---------------------------------------------------------------------------
// Tool contract
// ---------------------------------------------------------------------------

#[async_trait]
impl Tool for JsAnalyzeTool {
    fn name(&self) -> &str {
        JS_ANALYZE_TOOL_NAME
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
                    "enum": ["analyze", "extract_endpoints", "secrets", "fingerprints", "chunks", "favicon_hash", "batch"],
                    "description": "analyze=全量分析(默认)；batch=给定入口页面批量抓取页面引用的 JS 并分析（结果同时写入路径图与资产库）；favicon_hash=计算目标 favicon 的 FOFA mmh3 hash"
                },
                "url": { "type": "string", "description": "目标页面 URL（下载 HTML 提取 script src 与 chunk 映射；batch 模式必填 url 或 urls）" },
                "urls": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "batch 模式的多个入口页面 URL（最多 10 个；与 url 可同时使用）"
                },
                "script_url": { "type": "string", "description": "直接分析的单个 JS URL（可选，与 url 可同时使用）" },
                "use_captured_js": { "type": "boolean", "description": "是否包含当前会话/项目已抓取的 JS（默认 true；batch 模式默认 false）" },
                "include_unassigned": { "type": "boolean", "description": "是否包含当前会话中未归属（project_id=null，如手动接管标签页）的抓包 JS/流量条目（默认 false）" },
                "traffic_id": { "type": "integer", "minimum": 0, "description": "指定单个流量条目 id（JS 响应体）" },
                "traffic_ids": {
                    "type": "array",
                    "items": { "type": "integer", "minimum": 0 },
                    "description": "指定要分析的流量条目 id（JS 响应体）"
                },
                "dir": { "type": "string", "description": "本地 JS 目录（在 cwd 内，递归扫描 *.js）" },
                "fetch_missing_chunks": { "type": "boolean", "description": "是否补抓 runtime 推导出的未加载 chunk（默认 true，最多 30 个）" },
                "max_scripts": { "type": "integer", "minimum": 1, "maximum": 100, "description": "最多分析多少个 JS（默认 40）" },
                "max_bytes": { "type": "integer", "minimum": 1024, "maximum": 5242880, "description": "单个脚本/页面最大字节数（默认 5MB）" },
                "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 120000, "description": "网络请求超时毫秒（默认 25000）" },
                "persist": { "type": "boolean", "description": "是否写入路径图与黑板（默认 true）" }
            }
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        // Writes the site map, the session blackboard and (main agent only) the topology.
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        // Writes sitemap, blackboard and topology concurrently with other tools would race
        // read-modify-write updates; run sequentially (BUG-28).
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let args = match parse_input(&input) {
            Ok(args) => args,
            Err(msg) => return Ok(ToolResult::error(format!("js_analyze: {msg}"))),
        };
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
            Err(err) => return Ok(ToolResult::error(format!("js_analyze: {err}"))),
        };
        let policy = pool.policy_config();
        let inter_scope = load_project_scope(ctx);

        if args.action == "favicon_hash" {
            return run_favicon_hash(&args, &policy, inter_scope.as_deref()).await;
        }

        let store = pool.sitemap_store();
        let traffic_store = pool.traffic_store();
        let session_id = ctx_session(ctx);
        let project_id = ctx_project(ctx);
        let session_target = persistence_target(ctx);
        let mut collector = ScriptCollector::default();
        let scope_ref = inter_scope.as_deref();

        let cancel_flag = ctx.cancel_flag();
        let mut cancelled = is_cancelled(cancel_flag.as_deref());

        // 1. Explicitly requested traffic entries.
        for id in &args.traffic_ids {
            if cancelled {
                break;
            }
            let Some(detail) = traffic_store.get(*id) else {
                collector.skipped += 1;
                collector.notes.push(format!("traffic #{id} not found"));
                continue;
            };
            if !entry_accessible_in_session(
                detail.summary.project_id.as_deref(),
                detail.summary.session_id.as_deref(),
                project_id.as_deref(),
                session_id.as_deref(),
                args.include_unassigned,
            ) {
                collector.skipped += 1;
                collector.notes.push(access_denied_note(
                    *id,
                    &detail.summary,
                    project_id.as_deref(),
                    session_id.as_deref(),
                    args.include_unassigned,
                ));
                continue;
            }
            match extract_js_body(&detail, args.max_bytes) {
                Some(body) => {
                    let url = detail.summary.url.clone();
                    let origin = traffic_site_origin(&detail);
                    collector.push(CollectedScript {
                        url,
                        origin,
                        body,
                        traffic_id: Some(*id),
                        instance_key: detail.summary.instance_key.clone(),
                        local: false,
                    });
                }
                None => {
                    collector.skipped += 1;
                    collector
                        .notes
                        .push(format!("traffic #{id} has no usable JS body (missing/truncated/too large)"));
                }
            }
        }

        // 2. Captured JS of the current session/project (plus explicitly opted-in unassigned
        // entries of the caller's own session).
        if !cancelled && args.use_captured_js {
            let mut summaries = traffic_store.query(&TrafficFilter {
                session_id: session_id.clone(),
                project_id: project_id.clone(),
                limit: MAX_CAPTURED_QUERY,
                ..TrafficFilter::default()
            });
            if args.include_unassigned {
                if let Some(sid) = session_id.as_deref() {
                    let unassigned_filter = TrafficFilter {
                        session_id: Some(sid.to_string()),
                        project_id: None,
                        unassigned: true,
                        limit: MAX_CAPTURED_QUERY,
                        ..TrafficFilter::default()
                    };
                    let mut seen: HashSet<u64> = summaries.iter().map(|s| s.id).collect();
                    for summary in traffic_store.query(&unassigned_filter) {
                        if seen.insert(summary.id) {
                            summaries.push(summary);
                        }
                    }
                    summaries.sort_by(|a, b| b.id.cmp(&a.id));
                }
            } else if project_id.is_some()
                && let Some(sid) = session_id.as_deref()
            {
                let hidden_unassigned = traffic_store
                    .query(&TrafficFilter {
                        session_id: Some(sid.to_string()),
                        project_id: None,
                        unassigned: true,
                        limit: MAX_CAPTURED_QUERY,
                        ..TrafficFilter::default()
                    })
                    .iter()
                    .filter(|summary| is_js_summary(summary))
                    .count();
                if hidden_unassigned > 0 {
                    collector.notes.push(format!(
                        "skipped {hidden_unassigned} unassigned (project_id=null) script traffic entries from this session; set `include_unassigned: true` to include them"
                    ));
                }
            }
            for summary in summaries {
                if is_cancelled(cancel_flag.as_deref()) {
                    cancelled = true;
                    break;
                }
                if collector.scripts.len() >= MAX_COLLECTED_CAPTURED {
                    break;
                }
                if !is_js_summary(&summary) {
                    continue;
                }
                if !entry_accessible_in_session(
                    summary.project_id.as_deref(),
                    summary.session_id.as_deref(),
                    project_id.as_deref(),
                    session_id.as_deref(),
                    args.include_unassigned,
                ) {
                    continue;
                }
                let Some(detail) = traffic_store.get(summary.id) else {
                    continue;
                };
                match extract_js_body(&detail, args.max_bytes) {
                    Some(body) => {
                        let origin = traffic_site_origin(&detail);
                        collector.push(CollectedScript {
                            url: detail.summary.url.clone(),
                            origin,
                            body,
                            traffic_id: Some(summary.id),
                            instance_key: detail.summary.instance_key.clone(),
                            local: false,
                        });
                    }
                    None => {
                        collector.skipped += 1;
                    }
                }
            }
        }

        // 3. Local directory.
        let origin_hint = args
            .url
            .as_deref()
            .or(args.script_url.as_deref())
            .and_then(origin_of);
        if !cancelled
            && let Some(dir_raw) = args.dir.as_deref()
        {
            match collect_local_dir(dir_raw, ctx, &args, origin_hint.as_deref(), &mut collector)
                .await
            {
                Ok(scan_cancelled) => {
                    if scan_cancelled {
                        cancelled = true;
                    }
                }
                Err(msg) => return Ok(ToolResult::error(format!("js_analyze: {msg}"))),
            }
        }

        // 4. Direct script URL.
        if !cancelled
            && let Some(script_url) = args.script_url.as_deref()
        {
            match fetch_scoped_cancellable(
                script_url,
                &policy,
                scope_ref,
                args.timeout_ms,
                args.max_bytes,
                cancel_flag.clone(),
            )
            .await
            {
                Ok(res) => {
                    if res.status >= 400 {
                        return Ok(ToolResult::error(format!(
                            "js_analyze: HTTP {} fetching {}",
                            res.status,
                            redact_url(&res.final_url)
                        )));
                    }
                    if res.truncated {
                        collector.skipped += 1;
                        collector.notes.push(format!(
                            "script exceeds max_bytes and was skipped: {}",
                            redact_url(&res.final_url)
                        ));
                    } else {
                        let origin = origin_of(&res.final_url)
                            .or_else(|| origin_of(script_url))
                            .unwrap_or_else(|| LOCAL_ORIGIN_PREFIX.to_string());
                        collector.push(CollectedScript {
                            url: res.final_url.clone(),
                            origin,
                            body: res.text,
                            traffic_id: None,
                            instance_key: None,
                            local: false,
                        });
                    }
                }
                Err(msg) if msg == CANCELLED_FETCH => cancelled = true,
                Err(msg) => return Ok(ToolResult::error(format!("js_analyze: {msg}"))),
            }
        }

        // 5. Remote page HTML (single `url`, plus any `urls` entry pages for batch mode).
        let mut pages_fetched = 0usize;
        if !cancelled {
            let mut page_urls: Vec<String> = Vec::new();
            if let Some(u) = args.url.as_deref() {
                page_urls.push(u.to_string());
            }
            for u in &args.urls {
                if !page_urls.iter().any(|existing| existing == u) {
                    page_urls.push(u.clone());
                }
            }
            for page_url in page_urls {
                if is_cancelled(cancel_flag.as_deref()) {
                    cancelled = true;
                    break;
                }
                match collect_remote_page(
                    &page_url,
                    &args,
                    &policy,
                    scope_ref,
                    &mut collector,
                    cancel_flag.clone(),
                )
                .await
                {
                    Ok(_origin) => {
                        pages_fetched += 1;
                        if is_cancelled(cancel_flag.as_deref()) {
                            cancelled = true;
                            break;
                        }
                    }
                    Err(msg) if msg == CANCELLED_FETCH => {
                        cancelled = true;
                        break;
                    }
                    Err(msg) if args.action == "batch"
                        && !msg.contains("out of scope")
                        && !msg.contains("blocked by policy") =>
                    {
                        // Batch mode keeps going with the remaining entry pages on ordinary
                        // HTTP/network failures; scope/policy rejections always fail the call.
                        collector.notes.push(format!(
                            "entry page failed: {}",
                            redact_url(&page_url)
                        ));
                        collector.notes.push(msg);
                    }
                    Err(msg) => return Ok(ToolResult::error(format!("js_analyze: {msg}"))),
                }
            }
        }

        // 6. Runtime-derived missing chunks.
        let (chunks_fetched, missing_chunk_urls) = if cancelled {
            (0usize, Vec::new())
        } else {
            let result = collect_missing_chunks(
                &args,
                &policy,
                scope_ref,
                &mut collector,
                cancel_flag.clone(),
            )
            .await;
            if is_cancelled(cancel_flag.as_deref()) {
                cancelled = true;
            }
            result
        };

        // 7. Truncate to max_scripts.
        if collector.scripts.len() > args.max_scripts {
            let overflow = collector.scripts.len() - args.max_scripts;
            collector.scripts.truncate(args.max_scripts);
            collector.skipped += overflow;
        }

        // 8. Analyze each script and merge.
        let mut merged = JsIntelReport::default();
        let mut per_script: Vec<(CollectedScript, JsIntelReport)> = Vec::new();
        let mut origins: HashSet<String> = HashSet::new();
        let scripts: Vec<CollectedScript> = collector.scripts.drain(..).collect();
        let total_scripts = scripts.len();
        for (index, script) in scripts.into_iter().enumerate() {
            if cancelled || is_cancelled(cancel_flag.as_deref()) {
                cancelled = true;
                collector.skipped += total_scripts.saturating_sub(index);
                break;
            }
            origins.insert(script.origin.clone());
            let origin_host = host_of(&script.origin);
            let report = {
                let in_scope_fn = |host: &str| -> bool {
                    if let Some(scope) = scope_ref
                        && scope.is_enforced()
                    {
                        return scope.host_in_scope(host);
                    }
                    same_site_domain(host, &origin_host)
                };
                analyze_source(&script.url, &script.body, &script.origin, &in_scope_fn)
            };
            merge_reports(&mut merged, report.clone());
            per_script.push((script, report));
        }
        merged.scripts_skipped = collector.skipped;

        // Optional backend/WAF fingerprinting from captured traffic samples.
        let mut traffic_samples: Vec<TrafficDetail> = Vec::new();
        let mut seen_traffic: HashSet<u64> = HashSet::new();
        for id in &args.traffic_ids {
            if let Some(detail) = traffic_store.get(*id)
                && entry_accessible_in_session(
                    detail.summary.project_id.as_deref(),
                    detail.summary.session_id.as_deref(),
                    project_id.as_deref(),
                    session_id.as_deref(),
                    args.include_unassigned,
                )
                && seen_traffic.insert(*id)
            {
                traffic_samples.push(detail);
            }
        }
        if args.use_captured_js && (session_id.is_some() || project_id.is_some()) {
            let filter = TrafficFilter {
                session_id: session_id.clone(),
                project_id: project_id.clone(),
                limit: MAX_TRAFFIC_FINGERPRINT_SAMPLES,
                ..TrafficFilter::default()
            };
            for summary in traffic_store.query(&filter) {
                if traffic_samples.len() >= MAX_TRAFFIC_FINGERPRINT_SAMPLES {
                    break;
                }
                if !seen_traffic.insert(summary.id) {
                    continue;
                }
                if !entry_accessible_in_session(
                    summary.project_id.as_deref(),
                    summary.session_id.as_deref(),
                    project_id.as_deref(),
                    session_id.as_deref(),
                    args.include_unassigned,
                ) {
                    continue;
                }
                if let Some(detail) = traffic_store.get(summary.id) {
                    traffic_samples.push(detail);
                }
            }
        }
        if !traffic_samples.is_empty() {
            let tech = crate::jsintel::fingerprint::scan_traffic(&traffic_samples);
            crate::jsintel::fingerprint::merge_tech_stack(&mut merged.tech_stack, tech);
        }

        // 9. Persist endpoints to the sitemap (skipped when the call was cancelled).
        let mut sitemap_disabled = false;
        let mut sitemap_endpoints_added = 0usize;
        if args.persist && !cancelled {
            if !store.is_enabled() {
                sitemap_disabled = true;
            } else {
                for (script, report) in &per_script {
                    let origin = if script.origin.trim().is_empty() {
                        origin_of(&script.url).unwrap_or_default()
                    } else {
                        script.origin.clone()
                    };
                    if origin.is_empty() {
                        continue;
                    }
                    let instance_key = script
                        .instance_key
                        .clone()
                        .filter(|k| !k.trim().is_empty())
                        .unwrap_or_else(|| default_instance_key(session_id.as_deref()));
                    // `SiteMapStore::ingest_script_source` strips URL fragments for the script
                    // dedupe key; turn the `#inline-N` marker into a unique query suffix so
                    // multiple inline scripts of the same page do not overwrite each other.
                    let ingest_url = sitemap_script_url(&script.url);
                    sitemap_endpoints_added += store.ingest_script_source(ScriptSourceInput {
                        script_url: ingest_url,
                        origin,
                        source: script.body.clone(),
                        session_id: session_id.clone(),
                        project_id: project_id.clone(),
                        instance_key,
                        extra_endpoints: report.endpoints.clone(),
                    });
                }
            }
        }

        // 9b. Persist extracted endpoints / domains / IPs to the asset data layer.
        let mut assets_written = 0usize;
        if args.persist && !cancelled {
            let asset_store = pool.assets_store();
            let mut written_ids: HashSet<u64> = HashSet::new();
            let now = now_unix_ms();
            for (script, report) in &per_script {
                let origin_host = host_of(&script.origin).trim().to_ascii_lowercase();
                for ep in report.endpoints.iter().filter(|e| !e.asset) {
                    let value = if ep.resolved_url.starts_with("http://")
                        || ep.resolved_url.starts_with("https://")
                    {
                        ep.resolved_url.clone()
                    } else if !script.origin.trim().is_empty() && ep.path.starts_with('/') {
                        format!("{}{}", script.origin.trim_end_matches('/'), ep.path)
                    } else if !ep.path.trim().is_empty() {
                        ep.path.clone()
                    } else {
                        continue;
                    };
                    let mut attrs = Map::new();
                    attrs.insert("path".to_string(), json!(ep.path));
                    if let Some(method) = ep.method.as_deref().filter(|m| !m.trim().is_empty()) {
                        attrs.insert("method".to_string(), json!(method));
                    }
                    if !ep.category_tag.trim().is_empty() {
                        attrs.insert("category_tag".to_string(), json!(ep.category_tag));
                    }
                    if !ep.confidence.trim().is_empty() {
                        attrs.insert("confidence".to_string(), json!(ep.confidence));
                    }
                    attrs.insert("script_url".to_string(), json!(script.url));
                    if !ep.param_hints.is_empty() {
                        attrs.insert("param_hints".to_string(), json!(ep.param_hints));
                    }
                    let draft = AssetDraft::new(
                        AssetKind::Endpoint,
                        value,
                        AssetSourceRecord {
                            source: AssetSource::JsAnalysis,
                            detail: Some(script.url.clone()),
                            queried_at: now,
                            summary: format!("js_analyze endpoint {}", ep.path),
                        },
                    )
                    .with_owner(project_id.clone(), session_id.clone())
                    .with_attributes(attrs);
                    if let Some(node) = asset_store.upsert(draft) {
                        written_ids.insert(node.id);
                    }
                }
                for d in &report.domains {
                    let host = d.host.trim().trim_end_matches('.').to_ascii_lowercase();
                    if host.is_empty() {
                        continue;
                    }
                    let kind = if !origin_host.is_empty() && host == origin_host {
                        AssetKind::Domain
                    } else {
                        AssetKind::Subdomain
                    };
                    let mut attrs = Map::new();
                    attrs.insert("in_scope".to_string(), json!(d.in_scope));
                    if !d.source.trim().is_empty() {
                        attrs.insert("source".to_string(), json!(d.source));
                    }
                    let draft = AssetDraft::new(
                        kind,
                        host,
                        AssetSourceRecord {
                            source: AssetSource::JsAnalysis,
                            detail: Some(script.url.clone()),
                            queried_at: now,
                            summary: format!("js_analyze domain {}", d.host),
                        },
                    )
                    .with_owner(project_id.clone(), session_id.clone())
                    .with_attributes(attrs);
                    if let Some(node) = asset_store.upsert(draft) {
                        written_ids.insert(node.id);
                    }
                }
            }
            for ip in &merged.ips {
                if ip.ip.trim().is_empty() {
                    continue;
                }
                let mut attrs = Map::new();
                attrs.insert("in_scope".to_string(), json!(ip.in_scope));
                attrs.insert("private".to_string(), json!(ip.private));
                if !ip.script_url.trim().is_empty() {
                    attrs.insert("script_url".to_string(), json!(ip.script_url));
                }
                let draft = AssetDraft::new(
                    AssetKind::Ip,
                    ip.ip.clone(),
                    AssetSourceRecord {
                        source: AssetSource::JsAnalysis,
                        detail: (!ip.script_url.trim().is_empty()).then(|| ip.script_url.clone()),
                        queried_at: now,
                        summary: "js_analyze ip literal".to_string(),
                    },
                )
                .with_owner(project_id.clone(), session_id.clone())
                .with_attributes(attrs);
                if let Some(node) = asset_store.upsert(draft) {
                    written_ids.insert(node.id);
                }
            }
            assets_written = written_ids.len();
        }

        // 10. Persist intel to the blackboard + topology.
        let mut traffic_by_url: HashMap<String, u64> = HashMap::new();
        for (script, _) in &per_script {
            if let Some(tid) = script.traffic_id {
                traffic_by_url.entry(script.url.clone()).or_insert(tid);
            }
        }
        let mut warnings = collector.notes.clone();
        if cancelled {
            warnings.push("analysis cancelled before persisting partial results".into());
        }
        let mut blackboard_saved = false;
        let mut topology_updated = false;
        let mut topology_nodes_added = 0usize;
        if args.persist && !cancelled {
            if let Some((session_dir, sid)) = session_target.clone() {
                let author = author_from_ctx(ctx);
                let report_for_bb = merged.clone();
                let traffic_map = traffic_by_url.clone();
                let dir_for_bb = session_dir.clone();
                let sid_for_bb = sid.clone();
                let bb_res = tokio::task::spawn_blocking(move || {
                    write_intel_blackboard(
                        &dir_for_bb,
                        &sid_for_bb,
                        &author,
                        &report_for_bb,
                        &traffic_map,
                    )
                })
                .await;
                match bb_res {
                    Ok(Ok(())) => blackboard_saved = true,
                    Ok(Err(msg)) => warnings.push(msg),
                    Err(err) => warnings.push(format!("blackboard task failed: {err}")),
                }
                if is_main_agent(ctx) {
                    let domains = merged.domains.clone();
                    let dir_for_topo = session_dir;
                    let sid_for_topo = sid;
                    let topo_res = tokio::task::spawn_blocking(move || {
                        topology::with_session_topology_lock(
                            &dir_for_topo,
                            &sid_for_topo,
                            || write_intel_topology(&dir_for_topo, &sid_for_topo, &domains),
                        )
                    })
                    .await;
                    match topo_res {
                        Ok(Ok((Some(topology), added))) => {
                            topology_updated = true;
                            topology_nodes_added = added;
                            if let Some(tx) = &ctx.subagent_event_tx {
                                let _ = tx.send(AgentEvent::TopologyUpdate { topology });
                            }
                        }
                        Ok(Ok((None, _))) => {}
                        Ok(Err(msg)) => warnings.push(msg),
                        Err(err) => warnings.push(format!("topology task failed: {err}")),
                    }
                }
            } else {
                warnings.push("persist skipped for blackboard/topology: no active session".into());
            }
        }

        // 11. Build the compact JSON summary.
        let (scope_enforced, scope_summary) = match &inter_scope {
            Some(scope) if scope.is_enforced() => (
                true,
                json!({ "domains": scope.domains, "cidrs": scope.cidrs }),
            ),
            _ => (false, json!({ "domains": [], "cidrs": [] })),
        };
        let non_asset: Vec<&IntelEndpoint> = merged.endpoints.iter().filter(|e| !e.asset).collect();
        let mut by_tag: BTreeMap<String, usize> = BTreeMap::new();
        for ep in &non_asset {
            let tag = if ep.category_tag.trim().is_empty() {
                category_tag(&ep.path, ep.method.as_deref()).to_string()
            } else {
                ep.category_tag.trim().to_ascii_lowercase()
            };
            *by_tag.entry(tag).or_insert(0) += 1;
        }
        let hidden_js_only = compute_hidden_js_only(
            &store,
            &origins,
            session_id.as_deref(),
            project_id.as_deref(),
            &merged.endpoints,
        );
        let sample_endpoints = build_sample_endpoints(&merged.endpoints);
        let secrets_items: Vec<Value> = merged
            .secrets
            .iter()
            .take(10)
            .map(|s| secret_json(s, &traffic_by_url))
            .collect();
        let subdomains_in_scope: Vec<String> = distinct_hosts(
            merged.domains.iter().filter(|d| d.in_scope),
        );
        let out_of_scope_hosts: Vec<String> = distinct_hosts(
            merged.domains.iter().filter(|d| !d.in_scope),
        );
        let configs_preview: Vec<Value> = merged
            .configs
            .iter()
            .take(5)
            .map(|c| {
                json!({
                    "key": c.key,
                    "script_url": c.script_url,
                    "preview": c.content.chars().take(300).collect::<String>(),
                })
            })
            .collect();
        let missing_capped: Vec<String> = missing_chunk_urls.iter().take(50).cloned().collect();

        let mut out = json!({
            "ok": true,
            "action": args.action,
            "scope_enforced": scope_enforced,
            "scope_summary": scope_summary,
            "scripts_analyzed": merged.scripts_analyzed,
            "scripts_skipped": collector.skipped,
            "tech_stack": serde_json::to_value(&merged.tech_stack).unwrap_or_else(|_| json!({})),
            "endpoint_stats": {
                "total": non_asset.len(),
                "hidden_js_only": hidden_js_only,
                "by_tag": by_tag,
            },
            "sample_endpoints": sample_endpoints,
            "secrets_summary": { "total": merged.secrets.len(), "items": secrets_items },
            "configs_total": merged.configs.len(),
            "configs": configs_preview,
            "missing_chunk_urls": missing_capped,
            "chunks_fetched": chunks_fetched,
            "subdomains_in_scope": subdomains_in_scope,
            "subdomains_out_of_scope_count": out_of_scope_hosts.len(),
            "sitemap_endpoints_added": sitemap_endpoints_added,
            "assets_written": assets_written,
            "pages_fetched": pages_fetched,
            "blackboard_saved": blackboard_saved,
            "topology_updated": topology_updated,
            "topology_nodes_added": topology_nodes_added,
            "hints": "完整端点用 site_map(action='list_endpoints', source='js_only') 或 category_tag 筛选查询；完整情报见黑板 intel:* key。",
        });
        if sitemap_disabled {
            out["sitemap_disabled"] = json!(true);
        }
        if cancelled {
            out["cancelled"] = json!(true);
        }
        if !collector.skipped_out_of_scope.is_empty() {
            out["skipped_out_of_scope"] = json!(
                collector
                    .skipped_out_of_scope
                    .iter()
                    .take(20)
                    .map(|u| redact_url(u))
                    .collect::<Vec<_>>()
            );
        }
        if !warnings.is_empty() {
            out["warnings"] = json!(warnings.iter().take(10).collect::<Vec<_>>());
        }
        let limit = if ctx.max_result_size_chars == 0 {
            RESULT_TARGET_CHARS
        } else {
            ctx.max_result_size_chars.min(RESULT_TARGET_CHARS)
        };
        let content = redact_tier_a(&bound_result_json(out, limit));
        let mut summary = format!(
            "js_analyze: {} scripts, {} endpoints, {} secrets",
            merged.scripts_analyzed,
            non_asset.len(),
            merged.secrets.len()
        );
        if cancelled {
            summary.push_str(" · cancelled");
        }
        Ok(ToolResult::ok(content).with_summary(summary))
    }
}

// ---------------------------------------------------------------------------
// Context helpers
// ---------------------------------------------------------------------------

fn ctx_session(ctx: &ToolContext) -> Option<String> {
    ctx.session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn ctx_project(ctx: &ToolContext) -> Option<String> {
    ctx.project_id
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
}

fn author_from_ctx(ctx: &ToolContext) -> String {
    let raw = ctx.caller_id.as_deref().map(str::trim).unwrap_or("");
    if raw.is_empty() {
        "js_analyze".to_string()
    } else {
        raw.chars().take(blackboard::MAX_AUTHOR_CHARS).collect()
    }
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

fn is_main_agent(ctx: &ToolContext) -> bool {
    let depth = ctx
        .parent_agent
        .as_ref()
        .map(|parent| parent.agent_depth)
        .unwrap_or(0);
    let caller_is_main = ctx
        .caller_id
        .as_deref()
        .map(str::trim)
        .is_none_or(|id| id.is_empty() || id == "main");
    depth == 0 && caller_is_main
}

fn default_instance_key(session_id: Option<&str>) -> String {
    match session_id {
        Some(sid) if !sid.trim().is_empty() => format!("session:{}", sid.trim()),
        _ => "default".to_string(),
    }
}

fn is_cancelled(flag: Option<&AtomicBool>) -> bool {
    flag.is_some_and(|flag| flag.load(Ordering::SeqCst))
}

fn is_js_summary(summary: &crate::traffic::TrafficSummary) -> bool {
    summary
        .resource_type
        .as_deref()
        .is_some_and(|rt| rt.eq_ignore_ascii_case("Script"))
        || is_script_mime(summary.mime.as_deref())
}

/// Human-readable reason why an explicit `traffic_ids` entry was skipped (shown in `warnings`).
fn access_denied_note(
    id: u64,
    summary: &crate::traffic::TrafficSummary,
    caller_project: Option<&str>,
    caller_session: Option<&str>,
    include_unassigned: bool,
) -> String {
    let norm = |value: Option<&str>| {
        value
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let entry_project = norm(summary.project_id.as_deref());
    let entry_session = norm(summary.session_id.as_deref());
    let caller_project = norm(caller_project);
    let caller_session = norm(caller_session);
    match (entry_project, caller_project) {
        (None, Some(_)) if !include_unassigned => format!(
            "traffic #{id} is unassigned (project_id=null); skipped — pass `include_unassigned: true` to include unattributed entries of the current session"
        ),
        (None, Some(_)) => format!(
            "traffic #{id} is unassigned and does not belong to the caller's session; skipped"
        ),
        (Some(entry), Some(caller)) if entry != caller => {
            format!("traffic #{id} belongs to another project; skipped")
        }
        (Some(_), Some(_)) => {
            format!("traffic #{id} belongs to another session; skipped")
        }
        (Some(_), None) if entry_session.is_none() || entry_session != caller_session => {
            format!("traffic #{id} is outside the caller's session scope; skipped")
        }
        _ => format!("traffic #{id} is outside the caller's scope; skipped"),
    }
}

fn strip_fragment(url: &str) -> String {
    url.trim().split('#').next().unwrap_or("").trim().to_string()
}

fn sitemap_script_url(url: &str) -> String {
    if let Some((base, frag)) = url.split_once("#inline-") {
        let sep = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sep}__inline={frag}")
    } else {
        url.to_string()
    }
}

/// Tier-A secret patterns mirrored from `jsintel::secrets` so every string we return or write
/// to the blackboard is masked even if an upstream snippet overlaps another secret.
fn tier_a_secret_regexes() -> &'static [Regex] {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        [
            r"\bLTAI[A-Za-z0-9]{12,20}\b",
            r"\bAKIA[0-9A-Z]{16}\b",
            r"\bAKID[A-Za-z0-9]{13,20}\b",
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            r"https://oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]+",
            r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]+",
        ]
        .iter()
        .map(|pattern| Regex::new(pattern).expect("tier-A redaction regex"))
        .collect()
    })
}

/// Mask raw Tier-A credential values in `text`. Safe to run on JSON text (replacements contain
/// no quotes or backslashes).
fn redact_tier_a(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();
    for re in tier_a_secret_regexes() {
        if !re.is_match(&out) {
            continue;
        }
        out = re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let raw = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if raw.starts_with("-----BEGIN") {
                    "[REDACTED PRIVATE KEY]".to_string()
                } else {
                    crate::jsintel::secrets::mask_secret(raw)
                }
            })
            .into_owned();
    }
    out
}

/// Defense-in-depth sanitizer for human-readable snippets (Tier-A masking + `redact_text`).
fn sanitize_secret_snippet(text: &str) -> String {
    crate::sitemap::extract::redact_text(&redact_tier_a(text))
}

// ---------------------------------------------------------------------------
// Project / session scope (`ScopePolicy` is the single source of truth, BUG-28)
// ---------------------------------------------------------------------------

fn load_project_scope(ctx: &ToolContext) -> Option<Arc<crate::scope::ScopePolicy>> {
    // Authoritative source: the ScopePolicy attached to the calling agent run (inherited by
    // subagents). Fall back to a tolerant read of the session meta / project JSON for
    // standalone contexts (CLI / tests) where no scope was attached to the tool context.
    // Uses `ScopePolicy` directly — never a separate scope implementation — so scheme
    // allow-list, `allow_ip_direct`, port matching and `host_in_scope` semantics are identical.
    let parse_enforced = |value: &Value| -> Option<Arc<crate::scope::ScopePolicy>> {
        serde_json::from_value::<crate::scope::ScopePolicy>(value.clone())
            .ok()
            .filter(|p| p.is_enforced())
            .map(Arc::new)
    };
    if let Some(policy) = ctx.scope() {
        return policy.is_enforced().then_some(policy);
    }
    let (session_dir, session_id) = persistence_target(ctx)?;
    let meta_path = crate::session_meta::meta_path(&session_dir, &session_id);
    let meta = std::fs::read_to_string(&meta_path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    if let Some(scope) = meta.as_ref().and_then(|m| m.get("scope")).and_then(parse_enforced)
    {
        return Some(scope);
    }
    let project_id = ctx_project(ctx).or_else(|| {
        meta.as_ref()
            .and_then(|m| m.get("project_id"))
            .and_then(Value::as_str)
            .map(str::to_string)
    })?;
    let projects_path = crate::projects::ProjectStore::open(&session_dir).path().to_path_buf();
    let text = std::fs::read_to_string(projects_path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let projects = value.get("projects").and_then(Value::as_array)?;
    let project = projects
        .iter()
        .find(|p| p.get("id").and_then(Value::as_str) == Some(project_id.as_str()))?;
    project
        .get("scope")
        .filter(|v| !v.is_null())
        .and_then(parse_enforced)
}

fn normalized_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn same_site_domain(host: &str, base_host: &str) -> bool {
    let a = normalized_host(host);
    let b = normalized_host(base_host);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    if a.parse::<IpAddr>().is_ok() || b.parse::<IpAddr>().is_ok() {
        return false;
    }
    registrable_like(&a) == registrable_like(&b)
}

fn registrable_like(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return host.to_string();
    }
    let n = labels.len();
    let second = labels[n - 2];
    let last = labels[n - 1];
    let two_level = matches!(second, "com" | "net" | "org" | "gov" | "edu" | "ac" | "co")
        && matches!(last, "cn" | "uk" | "jp" | "kr" | "au" | "hk" | "tw" | "sg");
    let take = if two_level { 3 } else { 2 };
    labels[n - take..].join(".")
}

// ---------------------------------------------------------------------------
// Scope-aware HTTP fetch (policy + project scope on every hop, bounded bytes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FetchedResource {
    final_url: String,
    status: u16,
    mime_type: String,
    body: Vec<u8>,
    text: String,
    truncated: bool,
}

async fn fetch_scoped(
    url: &str,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
    timeout_ms: u64,
    max_bytes: usize,
) -> Result<FetchedResource, String> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    match tokio::time::timeout(
        timeout,
        fetch_scoped_inner(url, policy, scope, timeout_ms, max_bytes),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(format!(
            "request timed out after {timeout_ms} ms: {}",
            redact_url(url)
        )),
    }
}

const CANCELLED_FETCH: &str = "cancelled";

/// [`fetch_scoped`] that races the cooperative cancel flag so an in-flight fetch stops promptly.
async fn fetch_scoped_cancellable(
    url: &str,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
    timeout_ms: u64,
    max_bytes: usize,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<FetchedResource, String> {
    match cancel {
        Some(flag) if flag.load(Ordering::SeqCst) => Err(CANCELLED_FETCH.to_string()),
        Some(flag) => {
            tokio::select! {
                biased;
                _ = crate::providers::llm::wait_for_cancel(flag) => Err(CANCELLED_FETCH.to_string()),
                result = fetch_scoped(url, policy, scope, timeout_ms, max_bytes) => result,
            }
        }
        None => fetch_scoped(url, policy, scope, timeout_ms, max_bytes).await,
    }
}

async fn fetch_scoped_inner(
    url: &str,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
    timeout_ms: u64,
    max_bytes: usize,
) -> Result<FetchedResource, String> {
    let canonical = canonicalize_url(url).map_err(|e| format!("blocked by policy: {e}"))?;
    let mut current = Url::parse(&canonical)
        .map_err(|e| format!("invalid URL `{}`: {e}", redact_url(url)))?;
    if current.scheme() != "http" && current.scheme() != "https" {
        return Err(format!(
            "blocked by policy: scheme `{}` is not allowed (only http and https are permitted)",
            current.scheme()
        ));
    }
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let connect_timeout = timeout.min(Duration::from_secs(10));
    let mut redirects = 0usize;
    loop {
        if let Some(scope) = scope
            && scope.is_enforced()
        {
            scope.check_url(current.as_str()).map_err(|e| e.to_string())?;
        }
        let addrs = crate::browser::resolve_url_for_connect_async(current.as_str(), policy)
            .await
            .map_err(|reason| {
                if redirects == 0 {
                    format!("blocked by policy: {reason}")
                } else {
                    format!("blocked by policy on redirect: {reason}")
                }
            })?;
        let client = build_pinned_client(&current, &addrs, timeout, connect_timeout)?;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            ACCEPT,
            reqwest::header::HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,application/javascript;q=0.8,*/*;q=0.5",
            ),
        );
        headers.insert(
            ACCEPT_LANGUAGE,
            reqwest::header::HeaderValue::from_static("en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7"),
        );
        headers.insert(USER_AGENT, reqwest::header::HeaderValue::from_static(CHROME_UA));
        let mut resp = client
            .get(current.clone())
            .headers(headers)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "request failed for {}: {}",
                    redact_url(current.as_str()),
                    e.without_url()
                )
            })?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                if redirects >= MAX_HTTP_REDIRECTS {
                    return Err(format!(
                        "too many redirects (max {MAX_HTTP_REDIRECTS}) for {}",
                        redact_url(url)
                    ));
                }
                let next = current
                    .join(&location)
                    .map_err(|e| format!("invalid redirect location `{location}`: {e}"))?;
                if next.scheme() != "http" && next.scheme() != "https" {
                    return Err(format!(
                        "blocked by policy on redirect: scheme `{}` is not allowed",
                        next.scheme()
                    ));
                }
                if let Some(scope) = scope
                    && scope.is_enforced()
                {
                    scope
                        .check_url(next.as_str())
                        .map_err(|e| format!("redirect target {e}"))?;
                }
                current = next;
                redirects += 1;
                continue;
            }
        }
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let mime_type = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let mut body: Vec<u8> = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            format!(
                "failed reading {}: {}",
                redact_url(current.as_str()),
                e.without_url()
            )
        })? {
            if body.len().saturating_add(chunk.len()) > max_bytes {
                let remain = max_bytes.saturating_sub(body.len());
                body.extend_from_slice(&chunk[..remain]);
                truncated = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        let text = decode_text(&body, &content_type);
        let final_url = current.to_string();
        return Ok(FetchedResource {
            final_url,
            status,
            mime_type,
            body,
            text,
            truncated,
        });
    }
}

fn build_pinned_client(
    url: &Url,
    addrs: &[SocketAddr],
    timeout: Duration,
    connect_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(CHROME_UA)
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .gzip(true);
    if let Some(host) = url.host_str() {
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        if bare_host.parse::<IpAddr>().is_err() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder
        .build()
        .map_err(|err| format!("failed to build pinned HTTP client: {}", err.without_url()))
}

// ---------------------------------------------------------------------------
// Script collection
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CollectedScript {
    url: String,
    origin: String,
    body: String,
    traffic_id: Option<u64>,
    instance_key: Option<String>,
    local: bool,
}

#[derive(Default)]
struct ScriptCollector {
    scripts: Vec<CollectedScript>,
    seen: HashSet<(String, String)>,
    skipped: usize,
    skipped_out_of_scope: Vec<String>,
    notes: Vec<String>,
}

impl ScriptCollector {
    fn push(&mut self, script: CollectedScript) -> bool {
        if script.body.trim().is_empty() {
            self.skipped += 1;
            return false;
        }
        let hash = sha256_hex(script.body.as_bytes());
        let key = (strip_fragment(&script.url), hash);
        if !self.seen.insert(key) {
            return false;
        }
        self.scripts.push(script);
        true
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in digest.iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn extract_js_body(detail: &TrafficDetail, max_bytes: usize) -> Option<String> {
    let resp = detail.response.as_ref()?;
    if resp.body_unavailable {
        return None;
    }
    let body = resp.body.as_deref()?;
    if resp.body_truncated && detail.summary.body_bytes > max_bytes as u64 {
        return None;
    }
    let bytes = match resp.body_encoding {
        BodyEncoding::Text => body.as_bytes().to_vec(),
        BodyEncoding::Base64 => base64_decode(body).ok()?,
    };
    if bytes.len() > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn traffic_site_origin(detail: &TrafficDetail) -> String {
    // Prefer the page origin carried by a Referer header (script URL may be on a CDN).
    for body in [detail.request.as_ref(), detail.response.as_ref()].into_iter().flatten() {
        for (k, v) in &body.headers {
            if k.eq_ignore_ascii_case("referer")
                && let Some(origin) = origin_of(v)
            {
                return origin;
            }
        }
    }
    origin_of(&detail.summary.url)
        .or_else(|| origin_of(&format!("https://{}", detail.summary.host)))
        .unwrap_or_else(|| LOCAL_ORIGIN_PREFIX.to_string())
}

fn has_sensitive_component(path: &Path) -> Option<String> {
    for component in path.components() {
        if let Component::Normal(part) = component {
            let lower = part.to_string_lossy().to_ascii_lowercase();
            if SENSITIVE_COMPONENTS.contains(&lower.as_str())
                || lower == "id_rsa"
                || lower == "id_ed25519"
            {
                return Some(lower);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct LocalCandidate {
    path: PathBuf,
    canonical: PathBuf,
    size: u64,
    vendor_like: bool,
}

struct LocalScanOutcome {
    candidates: Vec<LocalCandidate>,
    notes: Vec<String>,
    skipped: usize,
    cancelled: bool,
}

/// Synchronous local-directory scan (canonicalize/metadata/ignore::WalkBuilder). Runs on the
/// blocking pool via [`collect_local_dir`] so it never stalls a Tokio worker thread.
fn scan_local_dir_blocking(
    raw_dir: &str,
    cwd: &Path,
    max_bytes: usize,
    max_scripts: usize,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<LocalScanOutcome, String> {
    let mut outcome = LocalScanOutcome {
        candidates: Vec::new(),
        notes: Vec::new(),
        skipped: 0,
        cancelled: false,
    };
    let cwd_canon = std::fs::canonicalize(cwd)
        .map_err(|e| format!("cwd is not accessible: {}", e))?;
    let raw_path = Path::new(raw_dir);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        cwd.join(raw_path)
    };
    let canonical_dir = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("`dir` not found or inaccessible: {e}"))?;
    let meta = std::fs::metadata(&canonical_dir)
        .map_err(|e| format!("`dir` metadata error: {e}"))?;
    if !meta.is_dir() {
        return Err(format!("`dir` is not a directory: {}", canonical_dir.display()));
    }
    if !canonical_dir.starts_with(&cwd_canon) {
        return Err(format!(
            "`dir` must be inside cwd ({}): {} resolves outside",
            cwd_canon.display(),
            candidate.display()
        ));
    }
    if let Some(sensitive) = has_sensitive_component(&canonical_dir) {
        return Err(format!(
            "refusing to scan sensitive directory component `{sensitive}`"
        ));
    }

    let root_for_filter = canonical_dir.clone();
    let mut builder = ignore::WalkBuilder::new(&canonical_dir);
    builder
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .parents(false)
        .follow_links(false)
        .threads(1)
        .filter_entry(move |entry| {
            if entry.path() == root_for_filter {
                return true;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name == "node_modules" || name == ".git" {
                return false;
            }
            if SENSITIVE_COMPONENTS.contains(&name.as_str()) {
                return false;
            }
            true
        });

    let mut visited = 0usize;
    for entry in builder.build().flatten() {
        if is_cancelled(cancel.as_deref()) {
            outcome.cancelled = true;
            outcome.notes.push("local dir scan cancelled".into());
            return Ok(outcome);
        }
        visited += 1;
        if visited > 20_000 {
            outcome.notes.push("local dir walk capped at 20000 entries".into());
            break;
        }
        let path = entry.path();
        if path == canonical_dir {
            continue;
        }
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        if !path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("js"))
        {
            continue;
        }
        let Ok(canonical) = std::fs::canonicalize(path) else {
            outcome.skipped += 1;
            continue;
        };
        if !canonical.starts_with(&cwd_canon) || has_sensitive_component(&canonical).is_some() {
            outcome.skipped += 1;
            outcome
                .notes
                .push(format!("skipped unsafe/symlink path: {}", path.display()));
            continue;
        }
        let Ok(meta) = std::fs::metadata(&canonical) else {
            outcome.skipped += 1;
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let size = meta.len();
        if size == 0 || size > max_bytes as u64 {
            outcome.skipped += 1;
            continue;
        }
        let name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let vendor_like =
            name.contains("chunk-vendors") || name.contains("polyfill") || name.contains("runtime");
        outcome.candidates.push(LocalCandidate {
            path: path.to_path_buf(),
            canonical,
            size,
            vendor_like,
        });
    }

    // Business bundles first (vendor/polyfill/runtime last), then largest first.
    outcome.candidates.sort_by(|a, b| {
        a.vendor_like
            .cmp(&b.vendor_like)
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.canonical.cmp(&b.canonical))
    });
    if outcome.candidates.len() > max_scripts {
        outcome.skipped += outcome.candidates.len() - max_scripts;
        outcome.candidates.truncate(max_scripts);
    }
    Ok(outcome)
}

/// Collect local `*.js` files. Returns `Ok(true)` when cancelled.
async fn collect_local_dir(
    raw_dir: &str,
    ctx: &ToolContext,
    args: &AnalyzeInput,
    origin_hint: Option<&str>,
    collector: &mut ScriptCollector,
) -> Result<bool, String> {
    let cwd = ctx.cwd.clone();
    let raw_dir_owned = raw_dir.to_string();
    let max_bytes = args.max_bytes;
    let max_scripts = args.max_scripts;
    let cancel_flag = ctx.cancel_flag();
    let scan_cancel = cancel_flag.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        scan_local_dir_blocking(&raw_dir_owned, &cwd, max_bytes, max_scripts, scan_cancel)
    })
    .await
    .map_err(|err| format!("local dir scan task failed: {err}"))??;
    collector.skipped += outcome.skipped;
    collector.notes.extend(outcome.notes);
    if outcome.cancelled || is_cancelled(cancel_flag.as_deref()) {
        return Ok(true);
    }

    let local_origin = origin_hint
        .map(str::to_string)
        .unwrap_or_else(|| LOCAL_ORIGIN_PREFIX.to_string());
    for candidate in outcome.candidates {
        if is_cancelled(cancel_flag.as_deref()) {
            collector.notes.push("local dir read cancelled".into());
            return Ok(true);
        }
        let bytes = match tokio::fs::read(&candidate.path).await {
            Ok(b) => b,
            Err(err) => {
                collector.skipped += 1;
                collector
                    .notes
                    .push(format!("failed to read {}: {err}", candidate.path.display()));
                continue;
            }
        };
        if bytes.is_empty() || bytes.len() > args.max_bytes {
            collector.skipped += 1;
            continue;
        }
        let body = String::from_utf8_lossy(&bytes).into_owned();
        let slash_path = candidate
            .canonical
            .to_string_lossy()
            .replace('\\', "/");
        let script_url = if slash_path.starts_with('/') {
            format!("file://{slash_path}")
        } else {
            format!("file:///{slash_path}")
        };
        collector.push(CollectedScript {
            url: script_url,
            origin: local_origin.clone(),
            body,
            traffic_id: None,
            instance_key: None,
            local: true,
        });
    }
    Ok(false)
}

fn looks_like_html(res: &FetchedResource) -> bool {
    let mime = res.mime_type.to_ascii_lowercase();
    if mime == "text/html" || mime == "application/xhtml+xml" {
        return true;
    }
    if !mime.is_empty() && !mime.starts_with("text/") && !mime.contains("xml") {
        return false;
    }
    let head = res.text.trim_start().to_ascii_lowercase();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<head")
        || head.starts_with("<body")
}

async fn collect_remote_page(
    page_url: &str,
    args: &AnalyzeInput,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
    collector: &mut ScriptCollector,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<String, String> {
    let res = fetch_scoped_cancellable(
        page_url,
        policy,
        scope,
        args.timeout_ms,
        args.max_bytes,
        cancel.clone(),
    )
    .await?;
    if res.status >= 400 {
        return Err(format!(
            "HTTP {} fetching {}",
            res.status,
            redact_url(&res.final_url)
        ));
    }
    let origin = origin_of(&res.final_url)
        .or_else(|| origin_of(page_url))
        .ok_or_else(|| format!("invalid page URL `{}`", redact_url(page_url)))?;
    // Parse HTML inside a scope so the non-Send `scraper::Html`/`Selector` values are dropped
    // before the first await point.
    let (external, inline_scripts) = {
        let html = Html::parse_document(&res.text);
        let script_sel = Selector::parse("script").expect("script selector");
        let mut external: Vec<String> = Vec::new();
        let mut inline_scripts: Vec<(String, String)> = Vec::new();
        let mut inline_idx = 0usize;
        for el in html.select(&script_sel) {
            if let Some(src) = el.value().attr("src").map(str::trim).filter(|s| !s.is_empty()) {
                let lower = src.to_ascii_lowercase();
                if lower.starts_with("data:")
                    || lower.starts_with("javascript:")
                    || lower.starts_with("blob:")
                {
                    continue;
                }
                let Ok(base) = Url::parse(&res.final_url) else {
                    continue;
                };
                let Ok(joined) = base.join(src) else {
                    continue;
                };
                if joined.scheme() != "http" && joined.scheme() != "https" {
                    continue;
                }
                let url = joined.to_string();
                if !external.contains(&url) {
                    external.push(url);
                }
            } else {
                let text: String = el.text().collect();
                if text.trim().is_empty() {
                    continue;
                }
                let idx = inline_idx;
                inline_idx += 1;
                inline_scripts.push((format!("{}#inline-{}", res.final_url, idx), text));
            }
        }
        (external, inline_scripts)
    };
    for (url, text) in inline_scripts {
        if is_cancelled(cancel.as_deref()) {
            return Err(CANCELLED_FETCH.to_string());
        }
        if text.len() > args.max_bytes {
            collector.skipped += 1;
            continue;
        }
        collector.push(CollectedScript {
            url,
            origin: origin.clone(),
            body: text,
            traffic_id: None,
            instance_key: None,
            local: false,
        });
    }

    let mut to_fetch: Vec<String> = Vec::new();
    for url in external {
        if is_cancelled(cancel.as_deref()) {
            return Err(CANCELLED_FETCH.to_string());
        }
        if let Some(scope) = scope
            && scope.is_enforced()
            && let Err(err) = scope.check_url(&url)
        {
            collector.skipped += 1;
            collector.skipped_out_of_scope.push(url);
            collector.notes.push(format!("skipped out-of-scope script: {err}"));
            continue;
        }
        to_fetch.push(url);
    }
    if to_fetch.len() > MAX_EXTERNAL_SCRIPTS_PER_PAGE {
        collector.skipped += to_fetch.len() - MAX_EXTERNAL_SCRIPTS_PER_PAGE;
        to_fetch.truncate(MAX_EXTERNAL_SCRIPTS_PER_PAGE);
    }
    if is_cancelled(cancel.as_deref()) {
        return Err(CANCELLED_FETCH.to_string());
    }
    let mut fetched: Vec<(usize, String, Result<FetchedResource, String>)> = stream::iter(
        to_fetch
            .into_iter()
            .enumerate()
            .map(|(idx, url)| {
                let cancel = cancel.clone();
                async move {
                    let result = fetch_scoped_cancellable(
                        &url,
                        policy,
                        scope,
                        args.timeout_ms,
                        args.max_bytes,
                        cancel,
                    )
                    .await;
                    (idx, url, result)
                }
            }),
    )
    .buffer_unordered(FETCH_CONCURRENCY)
    .collect()
    .await;
    fetched.sort_by_key(|(idx, _, _)| *idx);
    for (_idx, req_url, result) in fetched {
        if is_cancelled(cancel.as_deref()) {
            return Err(CANCELLED_FETCH.to_string());
        }
        match result {
            Ok(res) if res.status < 400 && !res.truncated && !looks_like_html(&res) => {
                collector.push(CollectedScript {
                    url: res.final_url.clone(),
                    origin: origin.clone(),
                    body: res.text,
                    traffic_id: None,
                    instance_key: None,
                    local: false,
                });
            }
            Ok(res) if res.status < 400 && res.truncated => {
                collector.skipped += 1;
                collector.notes.push(format!(
                    "script exceeds max_bytes and was skipped: {}",
                    redact_url(&req_url)
                ));
            }
            Ok(res) => {
                collector.skipped += 1;
                collector.notes.push(format!(
                    "script fetch HTTP {}: {}",
                    res.status,
                    redact_url(&req_url)
                ));
            }
            Err(err) if err == CANCELLED_FETCH => {
                return Err(CANCELLED_FETCH.to_string());
            }
            Err(err) => {
                collector.skipped += 1;
                collector
                    .notes
                    .push(format!("script fetch failed: {}: {err}", redact_url(&req_url)));
            }
        }
    }
    Ok(origin)
}

#[derive(Debug, Clone)]
struct ChunkCandidate {
    url: String,
    origin: String,
}

async fn collect_missing_chunks(
    args: &AnalyzeInput,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
    collector: &mut ScriptCollector,
    cancel: Option<Arc<AtomicBool>>,
) -> (usize, Vec<String>) {
    let collected_urls: HashSet<String> = collector
        .scripts
        .iter()
        .map(|s| strip_fragment(&s.url))
        .collect();
    let mut candidates: Vec<ChunkCandidate> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for script in &collector.scripts {
        if is_cancelled(cancel.as_deref()) {
            break;
        }
        if script.local {
            continue;
        }
        let origin_host = host_of(&script.origin);
        if origin_host.is_empty() || origin_host == "local.invalid" {
            continue;
        }
        for raw in extract_chunk_urls(&script.body, &script.origin) {
            if is_cancelled(cancel.as_deref()) {
                break;
            }
            let Ok(parsed) = Url::parse(&raw) else {
                continue;
            };
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                continue;
            }
            let Some(host) = parsed.host_str() else {
                continue;
            };
            if !same_site_domain(host, &origin_host) {
                continue;
            }
            let url = parsed.to_string();
            let bare = strip_fragment(&url);
            if collected_urls.contains(&bare) {
                continue;
            }
            if let Some(scope) = scope
                && scope.is_enforced()
                && scope.check_url(&url).is_err()
            {
                continue;
            }
            if seen.insert(bare.clone()) {
                candidates.push(ChunkCandidate {
                    url,
                    origin: script.origin.clone(),
                });
            }
        }
    }

    let mut fetched_urls: HashSet<String> = HashSet::new();
    let mut fetched_count = 0usize;
    if args.fetch_missing_chunks && !candidates.is_empty() && !is_cancelled(cancel.as_deref()) {
        let batch: Vec<ChunkCandidate> = candidates
            .iter()
            .take(MAX_CHUNK_FETCH)
            .cloned()
            .collect();
        let mut fetched: Vec<(usize, ChunkCandidate, Result<FetchedResource, String>)> = stream::iter(
            batch
                .into_iter()
                .enumerate()
                .map(|(idx, cand)| {
                    let cancel = cancel.clone();
                    async move {
                        let result = fetch_scoped_cancellable(
                            &cand.url,
                            policy,
                            scope,
                            args.timeout_ms,
                            args.max_bytes,
                            cancel,
                        )
                        .await;
                        (idx, cand, result)
                    }
                }),
        )
        .buffer_unordered(FETCH_CONCURRENCY)
        .collect()
        .await;
        fetched.sort_by_key(|(idx, _, _)| *idx);
        for (_idx, cand, result) in fetched {
            if is_cancelled(cancel.as_deref()) {
                break;
            }
            match result {
                Ok(res) if res.status < 400 && !res.truncated => {
                    let pushed = collector.push(CollectedScript {
                        url: cand.url.clone(),
                        origin: cand.origin.clone(),
                        body: res.text,
                        traffic_id: None,
                        instance_key: None,
                        local: false,
                    });
                    if pushed || collected_urls.contains(&strip_fragment(&cand.url)) {
                        fetched_urls.insert(strip_fragment(&cand.url));
                        if pushed {
                            fetched_count += 1;
                        }
                    }
                }
                Ok(res) => {
                    collector.notes.push(format!(
                        "chunk fetch HTTP {}: {}",
                        res.status,
                        redact_url(&cand.url)
                    ));
                }
                Err(err) if err == CANCELLED_FETCH => break,
                Err(err) => {
                    collector
                        .notes
                        .push(format!("chunk fetch failed: {}: {err}", redact_url(&cand.url)));
                }
            }
        }
    }
    let missing: Vec<String> = candidates
        .into_iter()
        .filter(|c| {
            let bare = strip_fragment(&c.url);
            !fetched_urls.contains(&bare) && !collected_urls.contains(&bare)
        })
        .map(|c| c.url)
        .take(200)
        .collect();
    (fetched_count, missing)
}

// ---------------------------------------------------------------------------
// Analysis / result helpers
// ---------------------------------------------------------------------------

fn distinct_hosts<'a>(domains: impl Iterator<Item = &'a DomainIntel>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for d in domains {
        let host = normalized_host(&d.host);
        if !host.is_empty() && seen.insert(host.clone()) {
            out.push(host);
        }
    }
    out.sort();
    out
}

fn secret_json(s: &SecretCandidate, traffic_by_url: &HashMap<String, u64>) -> Value {
    let mut value = json!({
        "kind": s.kind,
        "key_name": s.key_name,
        "masked_value": s.masked_value,
        "tier": s.tier,
        "script_url": s.script_url,
        "line": s.line,
        "snippet": sanitize_secret_snippet(&s.snippet).chars().take(200).collect::<String>(),
    });
    if let Some(tid) = traffic_by_url.get(&s.script_url) {
        value["traffic_id"] = json!(tid);
    }
    value
}

fn build_sample_endpoints(endpoints: &[IntelEndpoint]) -> Vec<Value> {
    let mut groups: BTreeMap<String, Vec<&IntelEndpoint>> = BTreeMap::new();
    for ep in endpoints.iter().filter(|e| !e.asset) {
        let tag = if ep.category_tag.trim().is_empty() {
            category_tag(&ep.path, ep.method.as_deref()).to_string()
        } else {
            ep.category_tag.trim().to_ascii_lowercase()
        };
        groups.entry(tag).or_default().push(ep);
    }
    let preferred = [
        "auth", "upload", "export", "delete", "add", "update", "list", "get", "other",
    ];
    let mut order: Vec<String> = preferred.iter().map(|s| s.to_string()).collect();
    for tag in groups.keys() {
        if !order.contains(tag) {
            order.push(tag.clone());
        }
    }
    let mut out: Vec<Value> = Vec::new();
    for tag in order {
        let Some(list) = groups.get(&tag) else { continue };
        for ep in list.iter().take(3) {
            if out.len() >= 25 {
                return out;
            }
            out.push(json!({
                "method": ep.method,
                "path": ep.path,
                "category_tag": tag,
                "base_inferred": ep.base_inferred,
            }));
        }
    }
    out
}

fn compute_hidden_js_only(
    store: &SiteMapStore,
    origins: &HashSet<String>,
    session_id: Option<&str>,
    project_id: Option<&str>,
    endpoints: &[IntelEndpoint],
) -> usize {
    let non_asset: Vec<&IntelEndpoint> = endpoints.iter().filter(|e| !e.asset).collect();
    if !store.is_enabled() {
        return non_asset.len();
    }
    let mut traffic_urls: HashSet<String> = HashSet::new();
    for summary in store.site_summaries_filtered(None, session_id, None, project_id) {
        if !origins.is_empty() && !origins.contains(&summary.origin) {
            continue;
        }
        for ep in store.site_endpoints_snapshot(&summary.site_key) {
            if ep.from_traffic {
                traffic_urls.insert(ep.resolved_url);
            }
        }
    }
    if traffic_urls.is_empty() {
        return non_asset.len();
    }
    non_asset
        .iter()
        .filter(|e| !traffic_urls.contains(&e.resolved_url))
        .count()
}

fn pretty_len(value: &Value) -> usize {
    serde_json::to_string_pretty(value)
        .map(|s| s.chars().count())
        .unwrap_or(usize::MAX)
}

fn array_at_mut<'a>(value: &'a mut Value, path: &[&str]) -> Option<&'a mut Vec<Value>> {
    let mut cur = value;
    for key in path {
        cur = cur.get_mut(*key)?;
    }
    cur.as_array_mut()
}

fn bound_result_json(mut value: Value, limit: usize) -> String {
    const ARRAYS: &[&[&str]] = &[
        &["sample_endpoints"],
        &["secrets_summary", "items"],
        &["tech_stack", "components"],
        &["tech_stack", "waf"],
        &["tech_stack", "backend"],
        &["tech_stack", "frontend"],
        &["configs"],
        &["subdomains_in_scope"],
        &["missing_chunk_urls"],
        &["skipped_out_of_scope"],
        &["warnings"],
        &["scope_summary", "domains"],
        &["scope_summary", "cidrs"],
    ];
    for _ in 0..64 {
        let serialized = match serde_json::to_string(&value) {
            Ok(s) => s,
            Err(_) => return "{\"ok\":true}".to_string(),
        };
        if serialized.chars().count() <= limit {
            return serialized;
        }
        let mut shrunk = false;
        for path in ARRAYS {
            if let Some(arr) = array_at_mut(&mut value, path)
                && !arr.is_empty()
            {
                let new_len = arr.len() / 2;
                arr.truncate(new_len);
                shrunk = true;
                break;
            }
        }
        if !shrunk {
            break;
        }
        value["truncated"] = json!(true);
    }
    serde_json::to_string(&value).unwrap_or_else(|_| "{\"ok\":true}".to_string())
}

// ---------------------------------------------------------------------------
// Favicon mmh3 hash (FOFA icon_hash compatible)
// ---------------------------------------------------------------------------

async fn run_favicon_hash(
    args: &AnalyzeInput,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
) -> Result<ToolResult, ToolError> {
    let raw_url = match args.url.as_deref().or(args.script_url.as_deref()) {
        Some(u) => u,
        None => {
            return Ok(ToolResult::error(
                "js_analyze: `favicon_hash` requires `url` (or `script_url`)",
            ));
        }
    };
    let page = match fetch_scoped(raw_url, policy, scope, args.timeout_ms, args.max_bytes).await {
        Ok(res) => res,
        Err(msg) => return Ok(ToolResult::error(format!("js_analyze: {msg}"))),
    };
    if page.status >= 400 {
        return Ok(ToolResult::error(format!(
            "js_analyze: HTTP {} fetching {}",
            page.status,
            redact_url(&page.final_url)
        )));
    }
    let path_lower = Url::parse(&page.final_url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_default();
    let (bytes, source_url) = if looks_like_html(&page) && !path_lower.ends_with("/favicon.ico") {
        match resolve_favicon_from_html(&page, args, policy, scope).await {
            Ok(pair) => pair,
            Err(msg) => return Ok(ToolResult::error(format!("js_analyze: {msg}"))),
        }
    } else {
        if page.truncated || page.body.len() > MAX_FAVICON_BYTES {
            return Ok(ToolResult::error(format!(
                "js_analyze: favicon exceeds {} bytes",
                MAX_FAVICON_BYTES
            )));
        }
        (page.body.clone(), page.final_url.clone())
    };
    if bytes.is_empty() {
        return Ok(ToolResult::error("js_analyze: favicon response body is empty"));
    }
    if bytes.len() > MAX_FAVICON_BYTES {
        return Ok(ToolResult::error(format!(
            "js_analyze: favicon exceeds {} bytes",
            MAX_FAVICON_BYTES
        )));
    }
    let hash = favicon_mmh3_from_bytes(&bytes);
    let out = json!({
        "ok": true,
        "action": "favicon_hash",
        "favicon_mmh3": hash,
        "fofa_query": format!("icon_hash=\"{hash}\""),
        "favicon_url": redact_url(&source_url),
        "bytes": bytes.len(),
    });
    Ok(ToolResult::ok(out.to_string()).with_summary(format!("favicon mmh3 {hash}")))
}

async fn resolve_favicon_from_html(
    page: &FetchedResource,
    args: &AnalyzeInput,
    policy: &BrowserPolicyConfig,
    scope: Option<&crate::scope::ScopePolicy>,
) -> Result<(Vec<u8>, String), String> {
    // Drop the non-Send scraper DOM before any await.
    let mut candidates: Vec<String> = {
        let mut candidates: Vec<String> = Vec::new();
        let doc = Html::parse_document(&page.text);
        if let Ok(link_sel) = Selector::parse("link[rel]") {
            for el in doc.select(&link_sel) {
                let rel = el.value().attr("rel").unwrap_or("").to_ascii_lowercase();
                if !(rel.contains("icon")) {
                    continue;
                }
                let Some(href) =
                    el.value().attr("href").map(str::trim).filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if href.to_ascii_lowercase().starts_with("data:") {
                    continue;
                }
                let Ok(base) = Url::parse(&page.final_url) else {
                    continue;
                };
                let Ok(resolved) = base.join(href) else {
                    continue;
                };
                if resolved.scheme() != "http" && resolved.scheme() != "https" {
                    continue;
                }
                let url = resolved.to_string();
                if !candidates.contains(&url) {
                    candidates.push(url);
                    if candidates.len() >= 3 {
                        break;
                    }
                }
            }
        }
        candidates
    };
    if let Ok(base) = Url::parse(&page.final_url)
        && let Some(origin) = origin_of(&page.final_url)
    {
        let path_lower = base.path().to_ascii_lowercase();
        if !path_lower.ends_with("/favicon.ico") {
            let default_favicon = format!("{origin}/favicon.ico");
            if !candidates.contains(&default_favicon) {
                candidates.push(default_favicon);
            }
        }
    }
    let mut last_err = String::new();
    for candidate in candidates {
        match fetch_scoped(&candidate, policy, scope, args.timeout_ms, MAX_FAVICON_BYTES).await {
            Ok(res) if res.status < 400 && !res.truncated && !looks_like_html(&res) => {
                if res.body.len() <= MAX_FAVICON_BYTES {
                    return Ok((res.body, res.final_url));
                }
                last_err = format!(
                    "favicon candidate {} exceeds {} bytes",
                    redact_url(&res.final_url),
                    MAX_FAVICON_BYTES
                );
            }
            Ok(res) if res.status < 400 && res.truncated => {
                last_err = format!(
                    "favicon candidate {} exceeds {} bytes",
                    redact_url(&res.final_url),
                    MAX_FAVICON_BYTES
                );
            }
            Ok(res) => {
                last_err = format!(
                    "favicon candidate {} returned HTTP {}",
                    redact_url(&res.final_url),
                    res.status
                );
            }
            Err(err) => {
                last_err = err;
            }
        }
    }
    Err(format!(
        "could not locate favicon for {}: {}",
        redact_url(&page.final_url),
        if last_err.is_empty() { "no candidate".to_string() } else { last_err }
    ))
}

/// Base64 encoding wrapped every 76 characters with a trailing newline — matches Python
/// `base64.encodebytes` used by FOFA `icon_hash` tooling.
fn favicon_base64_wrapped(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let encoded = STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 + 1);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out
}

/// Signed 32-bit MurmurHash3 (x86_32) with the given seed.
fn murmur3_x86_32(data: &[u8], seed: u32) -> i32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h1 = seed;
    let blocks = data.len() / 4;
    for i in 0..blocks {
        let mut k1 =
            u32::from_le_bytes([data[i * 4], data[i * 4 + 1], data[i * 4 + 2], data[i * 4 + 3]]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = &data[blocks * 4..];
    let mut k1: u32 = 0;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
    }
    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1 as i32
}

fn favicon_mmh3_from_bytes(bytes: &[u8]) -> i32 {
    murmur3_x86_32(favicon_base64_wrapped(bytes).as_bytes(), 0)
}

// ---------------------------------------------------------------------------
// Blackboard persistence (merge with existing entries, budget with truncated flag)
// ---------------------------------------------------------------------------

fn existing_content(board: &Blackboard, key: &str) -> Option<Value> {
    blackboard::find_entry(board, key).and_then(|e| serde_json::from_str::<Value>(&e.content).ok())
}

fn items_from_existing(existing: Option<&Value>, key: &str) -> Vec<Value> {
    match existing {
        Some(Value::Array(arr)) => arr.clone(),
        Some(Value::Object(obj)) => obj
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn merge_secret_items(
    existing: Vec<Value>,
    incoming: &[SecretCandidate],
    traffic_by_url: &HashMap<String, u64>,
) -> Vec<Value> {
    let mut out = existing;
    let mut seen: HashSet<(String, String, String)> = out
        .iter()
        .map(|v| {
            (
                v.get("kind").and_then(Value::as_str).unwrap_or("").to_string(),
                v.get("masked_value").and_then(Value::as_str).unwrap_or("").to_string(),
                v.get("script_url").and_then(Value::as_str).unwrap_or("").to_string(),
            )
        })
        .collect();
    for secret in incoming {
        let key = (
            secret.kind.clone(),
            secret.masked_value.clone(),
            secret.script_url.clone(),
        );
        if seen.insert(key) {
            out.push(secret_json(secret, traffic_by_url));
            continue;
        }
        if let Some(tid) = traffic_by_url.get(&secret.script_url)
            && let Some(existing) = out.iter_mut().find(|v| {
                v.get("kind").and_then(Value::as_str) == Some(secret.kind.as_str())
                    && v.get("masked_value").and_then(Value::as_str)
                        == Some(secret.masked_value.as_str())
                    && v.get("script_url").and_then(Value::as_str)
                        == Some(secret.script_url.as_str())
            })
            && existing.get("traffic_id").is_none()
        {
            existing["traffic_id"] = json!(tid);
        }
    }
    out
}

fn merge_config_items(existing: Vec<Value>, incoming: &[ConfigBlock]) -> Vec<Value> {
    let mut out = existing;
    let mut seen: HashSet<(String, String, String)> = out
        .iter()
        .map(|v| {
            (
                v.get("key").and_then(Value::as_str).unwrap_or("").to_string(),
                v.get("content").and_then(Value::as_str).unwrap_or("").to_string(),
                v.get("script_url").and_then(Value::as_str).unwrap_or("").to_string(),
            )
        })
        .collect();
    for cfg in incoming {
        let key = (cfg.key.clone(), cfg.content.clone(), cfg.script_url.clone());
        if seen.insert(key) {
            if let Ok(value) = serde_json::to_value(cfg) {
                out.push(value);
            }
        }
    }
    out
}

fn merge_domain_items(existing: Vec<Value>, incoming: &[DomainIntel]) -> Vec<Value> {
    let mut out = existing;
    for domain in incoming {
        let host = normalized_host(&domain.host);
        if host.is_empty() {
            continue;
        }
        if let Some(existing) = out.iter_mut().find(|v| {
            v.get("host")
                .and_then(Value::as_str)
                .map(normalized_host)
                .as_deref()
                == Some(host.as_str())
        }) {
            if existing.get("url").is_none_or(Value::is_null)
                && let Some(url) = &domain.url
            {
                existing["url"] = json!(url);
            }
            let was_in_scope = existing
                .get("in_scope")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            existing["in_scope"] = json!(was_in_scope || domain.in_scope);
            if existing
                .get("script_url")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                existing["script_url"] = json!(domain.script_url);
            }
            if existing
                .get("source")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                existing["source"] = json!(domain.source);
            }
            continue;
        }
        if let Ok(mut value) = serde_json::to_value(domain) {
            // Always keep a canonical lowercase host for stable dedupe across runs.
            value["host"] = json!(host);
            out.push(value);
        }
    }
    out
}

fn shrink_array_to_budget(
    value: &mut Value,
    array_key: &str,
    max_chars: usize,
    hard_cap: usize,
) -> bool {
    let mut truncated = false;
    if let Some(arr) = value.get_mut(array_key).and_then(Value::as_array_mut)
        && arr.len() > hard_cap
    {
        arr.truncate(hard_cap);
        truncated = true;
    }
    loop {
        if pretty_len(value) <= max_chars {
            break;
        }
        let Some(arr) = value.get_mut(array_key).and_then(Value::as_array_mut) else {
            break;
        };
        if arr.is_empty() {
            break;
        }
        let new_len = arr.len() / 2;
        arr.truncate(new_len);
        truncated = true;
    }
    truncated
}

fn shrink_tech_stack(value: &mut Value, max_chars: usize) -> bool {
    const KEYS: [&str; 4] = ["frontend", "backend", "waf", "components"];
    let mut truncated = false;
    loop {
        if pretty_len(value) <= max_chars {
            break;
        }
        let mut target: Option<(&'static str, usize)> = None;
        for key in KEYS {
            let len = value
                .get(key)
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if len > 0 && target.is_none_or(|(_, best)| len > best) {
                target = Some((key, len));
            }
        }
        let Some((key, len)) = target else { break };
        if let Some(arr) = value.get_mut(key).and_then(Value::as_array_mut) {
            arr.truncate(len / 2);
        }
        truncated = true;
    }
    truncated
}

fn post_blackboard(
    board: &mut Blackboard,
    key: &str,
    title: &str,
    kind: BlackboardKind,
    tags: &[&str],
    content: String,
    author: &str,
) -> Result<(), String> {
    blackboard::post_entry(
        board,
        BlackboardPost {
            key: Some(key.to_string()),
            title: Some(title.to_string()),
            content: Some(content),
            kind: Some(kind),
            tags: Some(tags.iter().map(|t| t.to_string()).collect()),
        },
        author,
        blackboard::now_ms(),
    )
    .map(|_| ())
    .map_err(|e| format!("blackboard `{key}`: {e}"))
}

fn write_intel_blackboard(
    session_dir: &Path,
    session_id: &str,
    author: &str,
    report: &JsIntelReport,
    traffic_by_url: &HashMap<String, u64>,
) -> Result<(), String> {
    if blackboard::blackboard_path(session_dir, session_id).is_none() {
        return Err(format!("blackboard unavailable: invalid session id `{session_id}`"));
    }
    blackboard::with_session_blackboard_lock(session_dir, session_id, || {
        let mut board = blackboard::load_blackboard(session_dir, session_id);

        // intel:tech-stack — merge into the existing TechStackReport (dedupe by name/version).
        {
            let existing = existing_content(&board, TECH_KEY);
            let mut tech = existing
                .and_then(|v| serde_json::from_value::<TechStackReport>(v).ok())
                .unwrap_or_default();
            crate::jsintel::fingerprint::merge_tech_stack(&mut tech, report.tech_stack.clone());
            let mut value = serde_json::to_value(&tech)
                .map_err(|e| format!("serialize tech stack: {e}"))?;
            if shrink_tech_stack(&mut value, BLACKBOARD_BUDGET_CHARS)
                && let Some(obj) = value.as_object_mut()
            {
                obj.insert("truncated".to_string(), json!(true));
            }
            let content = redact_tier_a(
                &serde_json::to_string_pretty(&value)
                    .map_err(|e| format!("serialize tech stack: {e}"))?,
            );
            post_blackboard(
                &mut board,
                TECH_KEY,
                "技术栈与指纹",
                BlackboardKind::Note,
                &["js_analyze", "intel", "tech"],
                content,
                author,
            )?;
        }

        // intel:secrets — masked candidates only, merged and capped at 50 items.
        {
            let existing = existing_content(&board, SECRETS_KEY);
            let prev_items = items_from_existing(existing.as_ref(), "items");
            let items = merge_secret_items(prev_items, &report.secrets, traffic_by_url);
            let mut value = json!({ "items": items, "truncated": false });
            let truncated = shrink_array_to_budget(&mut value, "items", BLACKBOARD_BUDGET_CHARS, 50);
            value["truncated"] = json!(truncated);
            let content = redact_tier_a(
                &serde_json::to_string_pretty(&value)
                    .map_err(|e| format!("serialize secrets: {e}"))?,
            );
            post_blackboard(
                &mut board,
                SECRETS_KEY,
                "JS 凭据候选（掩码）",
                BlackboardKind::Credential,
                &["js_analyze", "intel", "secrets"],
                content,
                author,
            )?;
        }

        // intel:config — redacted config blocks, merged by (key, content, script_url).
        {
            let existing = existing_content(&board, CONFIG_KEY);
            let prev_items = items_from_existing(existing.as_ref(), "items");
            let items = merge_config_items(prev_items, &report.configs);
            let mut value = json!({ "items": items, "truncated": false });
            let truncated = shrink_array_to_budget(&mut value, "items", BLACKBOARD_BUDGET_CHARS, 50);
            value["truncated"] = json!(truncated);
            let content = redact_tier_a(
                &serde_json::to_string_pretty(&value)
                    .map_err(|e| format!("serialize configs: {e}"))?,
            );
            post_blackboard(
                &mut board,
                CONFIG_KEY,
                "JS 配置对象与多环境",
                BlackboardKind::Note,
                &["js_analyze", "intel", "config"],
                content,
                author,
            )?;
        }

        // intel:subdomains — merge by host so repeated runs for different subdomains accumulate.
        {
            let existing = existing_content(&board, SUBDOMAINS_KEY);
            let prev_items = items_from_existing(existing.as_ref(), "domains");
            let items = merge_domain_items(prev_items, &report.domains);
            let mut value = json!({ "domains": items, "truncated": false });
            let truncated =
                shrink_array_to_budget(&mut value, "domains", BLACKBOARD_BUDGET_CHARS, 300);
            value["truncated"] = json!(truncated);
            let content = redact_tier_a(
                &serde_json::to_string_pretty(&value)
                    .map_err(|e| format!("serialize subdomains: {e}"))?,
            );
            post_blackboard(
                &mut board,
                SUBDOMAINS_KEY,
                "JS 提取域名与子域",
                BlackboardKind::Host,
                &["js_analyze", "intel", "subdomains"],
                content,
                author,
            )?;
        }

        let _meta_guard = crate::web::lock_meta_io();
        if crate::session::session_looks_deleted(session_dir, session_id) {
            return Err(format!(
                "session `{session_id}` was deleted; blackboard write aborted"
            ));
        }
        blackboard::save_blackboard(session_dir, session_id, &board)
            .map_err(|e| format!("failed to save blackboard: {e}"))
    })
}

// ---------------------------------------------------------------------------
// Topology persistence (main agent only)
// ---------------------------------------------------------------------------

fn write_intel_topology(
    session_dir: &Path,
    session_id: &str,
    domains: &[DomainIntel],
) -> Result<(Option<SessionTopology>, usize), String> {
    if topology::session_is_tombstoned(session_dir, session_id) {
        return Err(format!(
            "session `{session_id}` was deleted; topology write aborted"
        ));
    }
    let mut topology = topology::load_topology(session_dir, session_id).unwrap_or_default();
    let mut changed = false;
    let mut added = 0usize;
    for domain in domains {
        let host = normalized_host(&domain.host);
        if host.is_empty()
            || host == "local.invalid"
            || host.ends_with(".invalid")
            || host.parse::<IpAddr>().is_ok()
        {
            continue;
        }
        let id = format!("domain:{host}");
        if let Some(existing) = topology.nodes.iter_mut().find(|n| {
            n.id == id
                || n.hostname
                    .as_deref()
                    .map(|h| normalized_host(h) == host)
                    .unwrap_or(false)
                || n.domain
                    .as_deref()
                    .map(|h| normalized_host(h) == host)
                    .unwrap_or(false)
        }) {
            if !existing.tags.iter().any(|t| t == "js_analyze")
                && existing.tags.len() < topology::MAX_TAGS
            {
                existing.tags.push("js_analyze".to_string());
                changed = true;
            }
            continue;
        }
        if topology.nodes.len() >= topology::MAX_TOPOLOGY_NODES {
            break;
        }
        topology.nodes.push(TopologyNode {
            id,
            label: host.clone(),
            kind: TopologyNodeKind::Domain,
            ip: None,
            hostname: Some(host.clone()),
            domain: Some(host.clone()),
            os: None,
            services: Vec::new(),
            status: TopologyNodeStatus::Discovered,
            notes: Some(format!(
                "source: js_analyze; in_scope={}",
                domain.in_scope
            )),
            tags: vec!["js_analyze".to_string()],
        });
        changed = true;
        added += 1;
    }
    if !changed {
        return Ok((None, 0));
    }
    topology.updated_at_ms = crate::session_meta::now_unix_ms();
    topology::save_topology(session_dir, session_id, &topology)
        .map_err(|e| format!("failed to save topology: {e}"))?;
    Ok((Some(topology), added))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::AgentRegistry;
    use crate::agents::testing::{ScriptedProvider, TempDir, parent_context};
    use crate::browser::BrowserManagerConfig;
    use crate::engagement::EngagementMode;
    use crate::tools::registry::ToolRegistry;
    use crate::traffic::{TrafficConfig, TrafficStore};

    fn pool_for(dir: &Path, traffic: Arc<TrafficStore>) -> Arc<BrowserPool> {
        let _ = std::fs::create_dir_all(dir);
        let pool = Arc::new(BrowserPool::new(
            BrowserManagerConfig::default(),
            traffic,
            dir.join("profiles"),
            dir.join("screenshots"),
        ));
        // Tests install an in-memory asset store so js_analyze asset writes stay isolated.
        let _ = pool.install_assets_store(Arc::new(crate::assets::AssetStore::new(
            crate::assets::AssetStoreConfig::default(),
        )));
        pool
    }

    fn parent_ctx(dir: &Path, session: &str, depth: u32, caller: &str) -> ToolContext {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir, None);
        let mut ctx = parent_context(provider, ToolRegistry::new(), dir, agents);
        ctx.engagement_mode = EngagementMode::RedTeam;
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
    fn js_analyze_schema_and_validation() {
        let tool = JsAnalyzeTool::new();
        assert_eq!(tool.name(), JS_ANALYZE_TOOL_NAME);
        assert_eq!(tool.name(), "js_analyze");
        assert!(!tool.is_read_only(&json!({})), "writes sitemap/blackboard/topology");
        assert!(!tool.is_concurrency_safe(&json!({})));
        assert!(!tool.should_defer());
        assert!(tool.description().contains("intel:"));
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert!(schema.get("required").is_none());
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!([
                "analyze",
                "extract_endpoints",
                "secrets",
                "fingerprints",
                "chunks",
                "favicon_hash",
                "batch"
            ])
        );
        for key in [
            "action",
            "url",
            "urls",
            "script_url",
            "use_captured_js",
            "include_unassigned",
            "traffic_id",
            "traffic_ids",
            "dir",
            "fetch_missing_chunks",
            "max_scripts",
            "persist",
            "max_bytes",
            "timeout_ms",
        ] {
            assert!(schema["properties"].get(key).is_some(), "schema missing {key}");
        }

        let dir = TempDir::new("js-analyze-validate");
        let ctx = parent_ctx(dir.path(), "sess-validate", 0, "main");
        assert!(tool.validate_input(&json!({"action": "bogus"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "favicon_hash"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"max_scripts": 0}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"max_scripts": 101}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"traffic_ids": ["x"]}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"dir": 42}), &ctx).is_err());
        assert!(
            tool.validate_input(&json!({"url": "file:///etc/passwd"}), &ctx).is_err()
        );
        assert!(
            tool.validate_input(
                &json!({"action": "favicon_hash", "url": "https://example.com/favicon.ico"}),
                &ctx
            )
            .is_ok()
        );
        assert!(tool.validate_input(&json!({}), &ctx).is_ok(), "defaults to analyze");

        // A directory outside cwd is rejected at call time.
        let outside = TempDir::new("js-analyze-outside");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let pool = pool_for(dir.path(), Arc::new(TrafficStore::new(TrafficConfig::default())));
        let tool = JsAnalyzeTool::with_pool(pool);
        let res = rt
            .block_on(tool.call(
                json!({"dir": outside.path().to_string_lossy(), "use_captured_js": false}),
                &ctx,
            ))
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("inside cwd"), "{}", res.content);
    }

    #[tokio::test]
    async fn dir_analysis_counts_writes_blackboard_sitemap_and_topology() {
        let dir = TempDir::new("js-analyze-dir");
        std::fs::write(
            dir.path().join("app.js"),
            r#"const BASE = "/prod-api";
const api = axios.create({ baseURL: BASE });
const envUrl = "https://api.target.test/v1";
function listUsers() { return fetch("/system/user/list"); }
function exportUsers() { return fetch("/system/user/export"); }
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("chunk-vendors.js"),
            "/* Vue runtime */ window.__VUE__ = true; function createVNode() {} var __vite__ = 1;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("main.js"),
            r#"window.config = { baseURL: "https://api.target.test/prod-api", title: "demo" };
function login() { return fetch("/auth/login"); }
"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("README.txt"), "not javascript").unwrap();
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        std::fs::write(dir.path().join("assets").join("logo.svg"), "<svg/>").unwrap();

        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), Arc::clone(&traffic));
        let tool = JsAnalyzeTool::with_pool(Arc::clone(&pool));
        let ctx = parent_ctx(dir.path(), "sess-dir", 0, "main");
        let res = tool
            .call(
                json!({
                    "dir": dir.path().to_string_lossy(),
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).expect("result is JSON");
        assert_eq!(value["ok"], true, "{}", res.content);
        assert_eq!(value["scripts_analyzed"], 3, "{}", res.content);
        assert_eq!(value["scripts_skipped"], 0, "{}", res.content);
        let total = value["endpoint_stats"]["total"].as_u64().unwrap_or(0);
        assert!(total >= 4, "expected endpoints: {}", res.content);
        let by_tag = &value["endpoint_stats"]["by_tag"];
        assert!(by_tag["list"].as_u64().unwrap_or(0) >= 1, "{}", res.content);
        assert!(by_tag["export"].as_u64().unwrap_or(0) >= 1, "{}", res.content);
        assert!(by_tag["auth"].as_u64().unwrap_or(0) >= 1, "{}", res.content);
        let samples = value["sample_endpoints"].as_array().unwrap();
        assert!(samples.iter().any(|e| e["category_tag"] == "export"), "{}", res.content);
        assert!(
            samples
                .iter()
                .any(|e| e["path"] == "/prod-api/system/user/list" && e["base_inferred"] == true),
            "base-inferred sample missing: {}",
            res.content
        );
        // Fingerprints / configs were extracted from the local files.
        assert_eq!(value["blackboard_saved"], true, "{}", res.content);
        assert!(
            value["configs_total"].as_u64().unwrap_or(0) >= 1,
            "{}",
            res.content
        );

        // Blackboard has the four intel keys with JSON content and legal kinds.
        let session_dir = dir.path().join("sessions");
        let board = blackboard::load_blackboard(&session_dir, "sess-dir");
        for key in [TECH_KEY, SECRETS_KEY, CONFIG_KEY, SUBDOMAINS_KEY] {
            let entry = blackboard::find_entry(&board, key)
                .unwrap_or_else(|| panic!("blackboard missing {key}"));
            assert!(
                serde_json::from_str::<Value>(&entry.content).is_ok(),
                "{key} content must be JSON: {}",
                entry.content
            );
            assert!(entry.content.contains('\n'), "{key} should be pretty JSON");
        }
        assert_eq!(
            blackboard::find_entry(&board, SECRETS_KEY).unwrap().kind,
            BlackboardKind::Credential
        );
        assert_eq!(
            blackboard::find_entry(&board, SUBDOMAINS_KEY).unwrap().kind,
            BlackboardKind::Host
        );
        assert_eq!(
            blackboard::find_entry(&board, TECH_KEY).unwrap().kind,
            BlackboardKind::Note
        );
        let domains_entry = blackboard::find_entry(&board, SUBDOMAINS_KEY).unwrap();
        let domains_json: Value = serde_json::from_str(&domains_entry.content).unwrap();
        assert!(
            domains_json["domains"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["host"] == "api.target.test"),
            "{}",
            domains_entry.content
        );
        let tech_entry = blackboard::find_entry(&board, TECH_KEY).unwrap();
        assert!(
            tech_entry.content.contains("Vue") || tech_entry.content.contains("Vite"),
            "tech stack fingerprints missing: {}",
            tech_entry.content
        );

        // Endpoints were ingested into sitemap with category_tag + base_inferred metadata.
        let store = pool.sitemap_store();
        assert!(store.is_enabled());
        let summaries = store.site_summaries_filtered(None, Some("sess-dir"), None, None);
        let summary = summaries
            .iter()
            .find(|s| s.origin == "https://local.invalid")
            .expect("local.invalid site in sitemap");
        assert_eq!(summary.scripts, 3);
        assert!(summary.endpoints >= 4, "endpoints: {}", summary.endpoints);
        let eps = store.site_endpoints_snapshot(&summary.site_key);
        let meta = store.site_endpoint_meta_snapshot(&summary.site_key);
        let base_ep = eps
            .iter()
            .find(|e| e.path == "/prod-api/system/user/list")
            .expect("base-inferred endpoint in sitemap");
        let (tag, base_inferred) = meta.get(&base_ep.key).cloned().unwrap_or_default();
        assert!(base_inferred, "base_inferred flag must be stored");
        assert_eq!(tag, "list");
        let export_ep = eps
            .iter()
            .find(|e| e.path == "/system/user/export")
            .expect("export endpoint in sitemap");
        assert_eq!(meta.get(&export_ep.key).map(|m| m.0.as_str()), Some("export"));

        // Domains were written to the session topology (main agent).
        let topology = topology::load_topology(&session_dir, "sess-dir")
            .expect("topology persisted");
        assert!(
            topology
                .nodes
                .iter()
                .any(|n| n.hostname.as_deref() == Some("api.target.test")),
            "topology nodes: {:?}",
            topology.nodes
        );
        assert_eq!(value["topology_updated"], true, "{}", res.content);
    }

    #[tokio::test]
    async fn repeated_runs_merge_intel_subdomains_on_blackboard() {
        let dir = TempDir::new("js-analyze-merge");
        std::fs::create_dir_all(dir.path().join("one")).unwrap();
        std::fs::create_dir_all(dir.path().join("two")).unwrap();
        std::fs::write(
            dir.path().join("one").join("a.js"),
            r#"const api = "https://api.alpha.example.com/v1/users";
const portal = "https://alpha.example.com/home";
fetch("/api/list");
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("two").join("b.js"),
            r#"const api = "https://api.beta.example.com/v1/users";
const portal = "https://beta.example.com/home";
fetch("/api/detail");
"#,
        )
        .unwrap();

        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic);
        let tool = JsAnalyzeTool::with_pool(pool);
        let ctx = parent_ctx(dir.path(), "sess-merge", 0, "main");

        for sub in ["one", "two"] {
            let res = tool
                .call(
                    json!({
                        "dir": sub,
                        "use_captured_js": false,
                        "fetch_missing_chunks": false,
                    }),
                    &ctx,
                )
                .await
                .unwrap();
            assert!(!res.is_error, "{}", res.content);
            let value: Value = serde_json::from_str(&res.content).unwrap();
            assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
            assert_eq!(value["blackboard_saved"], true, "{}", res.content);
        }

        let board = blackboard::load_blackboard(&dir.path().join("sessions"), "sess-merge");
        let entry = blackboard::find_entry(&board, SUBDOMAINS_KEY).expect("intel:subdomains");
        let content: Value = serde_json::from_str(&entry.content).unwrap();
        let hosts: Vec<String> = content["domains"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|d| d["host"].as_str().map(str::to_string))
            .collect();
        for expected in [
            "api.alpha.example.com",
            "alpha.example.com",
            "api.beta.example.com",
            "beta.example.com",
        ] {
            assert!(
                hosts.iter().any(|h| h == expected),
                "missing {expected} in {hosts:?}"
            );
        }
        let alpha_count = hosts.iter().filter(|h| h.as_str() == "api.alpha.example.com").count();
        assert_eq!(alpha_count, 1, "deduped: {hosts:?}");
    }

    #[tokio::test]
    async fn traffic_ids_and_captured_js_are_project_scoped() {
        let dir = TempDir::new("js-analyze-traffic");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let req = json!({
            "key": "js1",
            "phase": "request",
            "request": {
                "method": "GET",
                "url": "https://app.test/static/app.js",
                "headers": { "Referer": "https://app.test/" },
                "timestamp_ms": 100,
            }
        });
        let body = "fetch('/api/user/list'); fetch('/api/user/export');";
        let res = json!({
            "key": "js1",
            "phase": "response",
            "response": {
                "status": 200,
                "status_text": "OK",
                "headers": { "Content-Type": "application/javascript" },
                "mime": "application/javascript",
                "resource_type": "Script",
                "body": body,
                "body_encoding": "text",
                "body_truncated": false,
                "encoded_data_length": body.len(),
                "timing": { "duration_ms": 1.0, "ttfb_ms": 0.5 },
            }
        });
        assert!(traffic.handle_notification_for_project(
            &req,
            Some("s1"),
            Some("inst"),
            Some("p1")
        ));
        assert!(traffic.handle_notification_for_project(
            &res,
            Some("s1"),
            Some("inst"),
            Some("p1")
        ));
        let id = traffic
            .query(&TrafficFilter { limit: 10, ..TrafficFilter::default() })
            .first()
            .expect("traffic entry")
            .id;
        let pool = pool_for(dir.path(), Arc::clone(&traffic));
        let tool = JsAnalyzeTool::with_pool(pool);

        // Wrong project: the entry is skipped, never analyzed.
        let mut other = parent_ctx(dir.path(), "s1", 0, "main");
        other.project_id = Some("p2".to_string());
        let res = tool
            .call(
                json!({
                    "traffic_ids": [id],
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &other,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 0, "{}", res.content);
        assert!(
            value["scripts_skipped"].as_u64().unwrap_or(0) >= 1,
            "{}",
            res.content
        );

        // Matching project via explicit traffic_ids.
        let matching = parent_ctx(dir.path(), "s1", 0, "main");
        let res = tool
            .call(
                json!({
                    "traffic_ids": [id],
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &matching,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
        assert!(
            value["endpoint_stats"]["by_tag"]["list"].as_u64().unwrap_or(0) >= 1,
            "{}",
            res.content
        );
        assert_eq!(value["blackboard_saved"], false, "persist=false skips writes");

        // Captured JS path (use_captured_js default true) picks the Script entry too.
        let res = tool
            .call(
                json!({
                    "use_captured_js": true,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &matching,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
        assert!(
            value["endpoint_stats"]["by_tag"]["export"].as_u64().unwrap_or(0) >= 1,
            "{}",
            res.content
        );
    }

    async fn spawn_mock_site() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let (status, ctype, body): (&str, &str, String) = match path.as_str() {
                        "/" => (
                            "200 OK",
                            "text/html",
                            r#"<!doctype html><html><body>
<script src="/app.js"></script>
<script>const inlinePath = "/inline/hello";</script>
</body></html>"#
                                .to_string(),
                        ),
                        "/app.js" => (
                            "200 OK",
                            "application/javascript",
                            r#"const BASE = "/prod-api";
const api = axios.create({ baseURL: BASE });
window.__webpack_require__ = {};
__webpack_require__.p = "/";
__webpack_require__.u = function(e) { return "static/js/" + e + "." + {42:"chunkhash"}[e] + ".js"; };
fetch("/system/user/list");"#
                                .to_string(),
                        ),
                        "/static/js/42.chunkhash.js" => (
                            "200 OK",
                            "application/javascript",
                            r#"fetch("/lazy/chunk/export");"#.to_string(),
                        ),
                        _ => ("404 Not Found", "text/plain", "not found".to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    #[test]
    fn load_project_scope_uses_scope_policy_semantics_directly() {
        use crate::scope::ScopePolicy;
        use crate::tools::contract::tool_ctx_with_test_scope;

        let dir = TempDir::new("js-scope-policy-unified");
        let policy = ScopePolicy {
            domains: vec!["example.com".into()],
            ports: vec![443],
            allow_ip_direct: true,
            ..ScopePolicy::default()
        };
        let ctx = tool_ctx_with_test_scope(parent_ctx(dir.path(), "s1", 0, "main"), policy.clone());
        let loaded = load_project_scope(&ctx).expect("enforced scope loaded");
        assert_eq!(*loaded, policy);

        // ws/wss must be rejected just like `ScopePolicy` (the old InterScope allowed them).
        assert!(loaded.check_url("wss://example.com/socket").is_err());
        assert!(loaded.check_url("ws://example.com/socket").is_err());
        assert!(loaded.check_url("https://example.com/ok").is_ok());
        // host_in_scope matches `ScopePolicy::host_in_scope` (ignores ports, checks domains).
        assert_eq!(
            loaded.host_in_scope("sub.example.com"),
            policy.host_in_scope("sub.example.com")
        );
        assert_eq!(
            loaded.host_in_scope("unrelated.test"),
            policy.host_in_scope("unrelated.test")
        );

        // Unenforced scope returns None from `load_project_scope` (preserving same_site fallback).
        let unenforced_ctx = tool_ctx_with_test_scope(parent_ctx(dir.path(), "s2", 0, "main"), ScopePolicy::default());
        assert!(load_project_scope(&unenforced_ctx).is_none());
        assert!(ScopePolicy::default().host_in_scope("anything.test"));
    }

    #[tokio::test]
    async fn remote_page_fetches_scripts_chunks_and_enforces_scope() {
        let base = spawn_mock_site().await;
        let dir = TempDir::new("js-analyze-remote");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let pool = Arc::new(BrowserPool::new(
            BrowserManagerConfig { policy, ..Default::default() },
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let _ = pool.install_assets_store(Arc::new(crate::assets::AssetStore::new(
            crate::assets::AssetStoreConfig::default(),
        )));
        let tool = JsAnalyzeTool::with_pool(Arc::clone(&pool));
        let ctx = parent_ctx(dir.path(), "sess-remote", 0, "main");
        let res = tool
            .call(
                json!({
                    "url": format!("{base}/"),
                    "use_captured_js": false,
                    "persist": true,
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 3, "{}", res.content);
        assert_eq!(value["chunks_fetched"], 1, "{}", res.content);
        assert!(value["missing_chunk_urls"].as_array().unwrap().is_empty());

        let store = pool.sitemap_store();
        let summaries = store.site_summaries_filtered(None, Some("sess-remote"), None, None);
        let summary = summaries
            .iter()
            .find(|s| s.origin == base)
            .expect("remote site in sitemap");
        let eps = store.site_endpoints_snapshot(&summary.site_key);
        for path in [
            "/prod-api/system/user/list",
            "/lazy/chunk/export",
            "/inline/hello",
        ] {
            assert!(
                eps.iter().any(|e| e.path == path),
                "missing {path} in {:?}",
                eps.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
            );
        }

        // A configured scope that excludes 127.0.0.1 blocks the request before any fetch.
        let scoped = crate::tools::contract::tool_ctx_with_test_scope(
            ctx.clone(),
            crate::scope::ScopePolicy {
                domains: vec!["example.test".to_string()],
                ..Default::default()
            },
        );
        let res = tool
            .call(
                json!({
                    "url": format!("{base}/"),
                    "use_captured_js": false,
                }),
                &scoped,
            )
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("out of scope"), "{}", res.content);
    }

    #[tokio::test]
    async fn secrets_are_masked_in_result_and_blackboard() {
        let dir = TempDir::new("js-analyze-secrets");
        // Built from parts so no raw key literal appears in source/tooling outputs.
        let raw_ak: &str = concat!("LTAI", "1234567890abcdefgh");
        std::fs::write(
            dir.path().join("app.js"),
            format!(
                r#"const cfg = {{ accessKeyId: "{raw_ak}", password: "hunter2" }};
window.config = {{ baseURL: "https://api.target.test/prod-api", apiKey: "{raw_ak}" }};
function login() {{ return fetch("/api/auth/login"); }}
"#
            ),
        )
        .unwrap();

        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic);
        let tool = JsAnalyzeTool::with_pool(pool);
        let ctx = parent_ctx(dir.path(), "sess-secret", 0, "main");
        let res = tool
            .call(
                json!({
                    "dir": dir.path().to_string_lossy(),
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(
            !res.content.contains(raw_ak),
            "result leaked the raw LTAI key: {}",
            res.content
        );
        assert!(
            !res.content.contains("hunter2"),
            "result leaked the raw password: {}",
            res.content
        );
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert!(value["secrets_summary"]["total"].as_u64().unwrap_or(0) >= 1);
        let items = value["secrets_summary"]["items"].as_array().unwrap();
        assert!(
            items.iter().any(|i| i["kind"] == "aliyun_ak"
                && i["tier"] == "A"
                && i["masked_value"] == "LTAI****efgh"),
            "masked aliyun candidate missing: {}",
            res.content
        );

        let path = dir
            .path()
            .join("sessions")
            .join("sess-secret.blackboard.json");
        let board_text = std::fs::read_to_string(&path).expect("blackboard file");
        assert!(!board_text.contains(raw_ak), "blackboard leaked raw AK");
        assert!(!board_text.contains("hunter2"), "blackboard leaked raw password");
        assert!(board_text.contains("LTAI****efgh"), "masked value expected in blackboard");
        let board = blackboard::load_blackboard(&dir.path().join("sessions"), "sess-secret");
        let secrets_entry = blackboard::find_entry(&board, SECRETS_KEY).expect("intel:secrets");
        assert_eq!(secrets_entry.kind, BlackboardKind::Credential);
        let json: Value = serde_json::from_str(&secrets_entry.content).unwrap();
        assert_eq!(json["truncated"], false);
        assert!(json["items"].is_array());
    }

    #[test]
    fn favicon_mmh3_matches_standard_vectors() {
        // Standard MurmurHash3 x86_32 seed=0 vectors (Python mmh3.hash).
        assert_eq!(murmur3_x86_32(b"foo", 0), -156908512);
        assert_eq!(murmur3_x86_32(b"hello", 0), 613153351);
        assert_eq!(murmur3_x86_32(b"", 0), 0);

        // base64.encodebytes wrapping: empty, short, and multi-line (>76 chars).
        assert_eq!(favicon_base64_wrapped(b""), "");
        assert_eq!(favicon_base64_wrapped(b"foo"), "Zm9v\n");
        let wrapped = favicon_base64_wrapped(&(0u8..100).collect::<Vec<_>>());
        assert_eq!(wrapped.lines().count(), 2);
        assert_eq!(wrapped.lines().next().unwrap().len(), 76);
        assert!(wrapped.ends_with('\n'));

        // FOFA icon_hash vectors (mmh3.hash(base64.encodebytes(bytes))).
        assert_eq!(favicon_mmh3_from_bytes(b""), 0);
        assert_eq!(favicon_mmh3_from_bytes(b"foo"), 851989093);
        assert_eq!(favicon_mmh3_from_bytes(&[0, 1, 2, 3]), 1904263176);
        assert_eq!(
            favicon_mmh3_from_bytes(&(0u8..100).collect::<Vec<_>>()),
            -1165240594
        );
    }

    #[test]
    fn blackboard_budget_truncation_truncates_items_and_sets_flag() {
        let items: Vec<Value> = (0..80)
            .map(|i| {
                json!({
                    "kind": "password_field",
                    "key_name": "password",
                    "masked_value": format!("****{i}"),
                    "tier": "B",
                    "script_url": format!("https://t.test/assets/very-long-script-name-{i}.js"),
                    "line": i,
                    "snippet": "x".repeat(200),
                })
            })
            .collect();
        let mut value = json!({ "items": items, "truncated": false });
        let truncated = shrink_array_to_budget(&mut value, "items", BLACKBOARD_BUDGET_CHARS, 50);
        value["truncated"] = json!(truncated);
        let items = value["items"].as_array().unwrap();
        assert!(truncated, "must report truncation");
        assert!(items.len() <= 50, "hard cap 50, got {}", items.len());
        assert!(
            pretty_len(&value) <= BLACKBOARD_BUDGET_CHARS,
            "budget exceeded: {}",
            pretty_len(&value)
        );
        assert!(pretty_len(&value) <= blackboard::MAX_CONTENT_CHARS);
    }

    #[test]
    fn merge_helpers_union_existing_and_incoming_items() {
        let existing_secret = json!({
            "kind": "aliyun_ak",
            "masked_value": "LTAI****1111",
            "script_url": "https://a.test/a.js",
        });
        let incoming = vec![
            SecretCandidate {
                kind: "aliyun_ak".into(),
                masked_value: "LTAI****1111".into(),
                script_url: "https://a.test/a.js".into(),
                tier: "A".into(),
                ..Default::default()
            },
            SecretCandidate {
                kind: "aws_ak".into(),
                masked_value: "AKIA****2222".into(),
                script_url: "https://b.test/b.js".into(),
                tier: "A".into(),
                ..Default::default()
            },
        ];
        let merged = merge_secret_items(vec![existing_secret], &incoming, &HashMap::new());
        assert_eq!(merged.len(), 2);

        let existing_domain = json!({
            "host": "api.a.example.com",
            "in_scope": false,
            "script_url": "https://a.test/a.js",
            "source": "js_url",
        });
        let incoming_domains = vec![
            DomainIntel {
                host: "API.A.example.com".into(),
                url: Some("https://api.a.example.com/v1".into()),
                script_url: "https://b.test/b.js".into(),
                in_scope: true,
                source: "multi_env".into(),
            },
            DomainIntel {
                host: "api.b.example.com".into(),
                url: None,
                script_url: "https://b.test/b.js".into(),
                in_scope: true,
                source: "js_url".into(),
            },
        ];
        let merged = merge_domain_items(vec![existing_domain], &incoming_domains);
        assert_eq!(merged.len(), 2);
        let a = merged
            .iter()
            .find(|d| d["host"] == "api.a.example.com")
            .unwrap();
        assert_eq!(a["in_scope"], true, "in_scope merged with OR");
        assert_eq!(a["url"], "https://api.a.example.com/v1");
        assert_eq!(a["script_url"], "https://a.test/a.js", "existing source preserved");
    }

    #[tokio::test]
    async fn favicon_hash_action_validates_url_and_policy() {
        let dir = TempDir::new("js-analyze-favicon");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic);
        let tool = JsAnalyzeTool::with_pool(pool);
        let ctx = parent_ctx(dir.path(), "sess-fav", 0, "main");
        // Metadata IP is always blocked by the URL policy even before any network request.
        let res = tool
            .call(
                json!({"action": "favicon_hash", "url": "http://169.254.169.254/favicon.ico"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("blocked by policy"), "{}", res.content);
    }

    fn parent_ctx_with_cancel(
        dir: &Path,
        session: &str,
        flag: Arc<AtomicBool>,
    ) -> ToolContext {
        let provider = Arc::new(ScriptedProvider::new(Vec::new()));
        let agents = AgentRegistry::with_user_dir(dir, None);
        let mut ctx = parent_context(provider, ToolRegistry::new(), dir, agents);
        ctx.engagement_mode = EngagementMode::RedTeam;
        ctx.agent_depth = 0;
        ctx.caller_id = "main".to_string();
        ctx.session_id = session.to_string();
        ctx.cancel_flag = Some(flag);
        ctx.tool_ctx.session_id = Some(session.to_string());
        ctx.session_dir = dir.join("sessions");
        let mut tool_ctx = ctx.execution_env().tool_ctx;
        tool_ctx.tool_output_dir = dir.join("tool-output");
        tool_ctx
    }

    fn seed_js_entry(
        traffic: &TrafficStore,
        key: &str,
        url: &str,
        body: &str,
        session: &str,
        project: Option<&str>,
    ) {
        let req = json!({
            "key": key, "phase": "request",
            "request": {
                "method": "GET", "url": url,
                "headers": {"Referer": "https://app.test/"},
                "timestamp_ms": 100,
            }
        });
        let res = json!({
            "key": key, "phase": "response",
            "response": {
                "status": 200, "status_text": "OK",
                "headers": {"Content-Type": "application/javascript"},
                "mime": "application/javascript", "resource_type": "Script",
                "body": body, "body_encoding": "text",
                "body_truncated": false,
                "encoded_data_length": body.len(),
                "timing": {"duration_ms": 1.0, "ttfb_ms": 0.5},
            }
        });
        assert!(traffic.handle_notification_for_project(&req, Some(session), Some("inst"), project));
        assert!(traffic.handle_notification_for_project(&res, Some(session), Some("inst"), project));
    }

    #[tokio::test]
    async fn traffic_ids_enforce_session_scope_and_include_unassigned_opt_in() {
        let dir = TempDir::new("js-analyze-session-scope");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        seed_js_entry(
            &traffic,
            "own",
            "https://app.test/own.js",
            "fetch('/own/endpoint');",
            "s1",
            Some("p1"),
        );
        seed_js_entry(
            &traffic,
            "cross",
            "https://app.test/cross.js",
            "fetch('/cross/endpoint');",
            "s2",
            Some("p1"),
        );
        seed_js_entry(
            &traffic,
            "loose",
            "https://loose.test/loose.js",
            "fetch('/loose/endpoint');",
            "s1",
            None,
        );
        let rows = traffic.query(&TrafficFilter { limit: 10, ..TrafficFilter::default() });
        let id_of = |key: &str| rows.iter().find(|s| s.key == key).unwrap().id;
        let own_id = id_of("own");
        let cross_id = id_of("cross");
        let loose_id = id_of("loose");

        let pool = pool_for(dir.path(), Arc::clone(&traffic));
        let tool = JsAnalyzeTool::with_pool(pool);
        let mut ctx = parent_ctx(dir.path(), "s1", 0, "main");
        ctx.project_id = Some("p1".to_string());

        // Same project but another session: denied with an explicit warning.
        let res = tool
            .call(
                json!({
                    "traffic_ids": [cross_id],
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 0, "{}", res.content);
        assert!(
            value["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("another session")),
            "{}",
            res.content
        );
        assert!(!res.content.contains("/cross/endpoint"));

        // Unassigned entry of the caller's own session: hidden unless explicitly opted in.
        let res = tool
            .call(
                json!({
                    "traffic_ids": [loose_id],
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 0, "{}", res.content);
        assert!(
            value["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("include_unassigned")),
            "{}",
            res.content
        );

        let res = tool
            .call(
                json!({
                    "traffic_ids": [loose_id],
                    "include_unassigned": true,
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
        assert!(res.content.contains("/loose/endpoint"), "{}", res.content);

        // Captured-JS path: own session only by default, plus same-session unassigned when
        // opted in; the other session's script is never analyzed.
        let res = tool
            .call(
                json!({
                    "use_captured_js": true,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
        assert!(res.content.contains("/own/endpoint"), "{}", res.content);
        assert!(!res.content.contains("/cross/endpoint"), "{}", res.content);
        assert!(!res.content.contains("/loose/endpoint"), "{}", res.content);
        assert!(
            value["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("unassigned")),
            "{}",
            res.content
        );

        let res = tool
            .call(
                json!({
                    "use_captured_js": true,
                    "include_unassigned": true,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 2, "{}", res.content);
        assert!(res.content.contains("/own/endpoint"), "{}", res.content);
        assert!(res.content.contains("/loose/endpoint"), "{}", res.content);
        assert!(!res.content.contains("/cross/endpoint"), "{}", res.content);

        // Own entry via explicit traffic_ids still works.
        let res = tool
            .call(
                json!({
                    "traffic_ids": [own_id],
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                    "persist": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
    }

    #[tokio::test]
    async fn cancel_flag_early_exits_scan_and_analysis_without_persisting() {
        let dir = TempDir::new("js-analyze-cancel");
        std::fs::write(
            dir.path().join("app.js"),
            "const api = 'https://api.target.test/v1'; fetch('/api/cancel/check');",
        )
        .unwrap();
        std::fs::write(dir.path().join("other.js"), "fetch('/api/cancel/other');").unwrap();

        // The blocking scanner itself stops promptly when the cancel flag is already set.
        let flag = Arc::new(AtomicBool::new(true));
        let scan = scan_local_dir_blocking(
            &dir.path().to_string_lossy(),
            dir.path(),
            5 * 1024 * 1024,
            40,
            Some(Arc::clone(&flag)),
        )
        .unwrap();
        assert!(scan.cancelled);
        assert!(scan.candidates.is_empty());

        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        seed_js_entry(
            &traffic,
            "cancel-js",
            "https://app.test/cancel.js",
            "fetch('/api/cancel/from-traffic');",
            "sess-cancel",
            Some("p1"),
        );
        let pool = pool_for(dir.path(), traffic);
        let tool = JsAnalyzeTool::with_pool(pool);
        let mut ctx = parent_ctx_with_cancel(dir.path(), "sess-cancel", Arc::clone(&flag));
        ctx.project_id = Some("p1".to_string());
        let started = std::time::Instant::now();
        let res = tool
            .call(
                json!({
                    "dir": dir.path().to_string_lossy(),
                    "use_captured_js": true,
                    "fetch_missing_chunks": true,
                    "persist": true,
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(started.elapsed() < Duration::from_secs(3), "cancel must exit promptly");
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["cancelled"], true, "{}", res.content);
        assert_eq!(value["scripts_analyzed"], 0, "{}", res.content);
        assert_eq!(value["blackboard_saved"], false, "{}", res.content);
        assert_eq!(value["topology_updated"], false, "{}", res.content);
        assert!(res.summary.as_deref().unwrap_or("").contains("cancelled"));
        assert!(
            !dir.path()
                .join("sessions")
                .join("sess-cancel.topology.json")
                .exists(),
            "cancelled run must not persist topology"
        );
    }

    #[tokio::test]
    async fn deleted_session_tombstone_blocks_js_analyze_topology_recreation() {
        let dir = TempDir::new("js-analyze-topo-tombstone");
        std::fs::write(
            dir.path().join("app.js"),
            "const api = 'https://api.target.test/v1'; fetch('/api/tombstone/check');",
        )
        .unwrap();
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic);
        let tool = JsAnalyzeTool::with_pool(pool);
        let session_id = "sess-tombstone";
        let ctx = parent_ctx(dir.path(), session_id, 0, "main");
        let session_dir = dir.path().join("sessions");
        topology::mark_session_deleted(&session_dir, session_id);

        let res = tool
            .call(
                json!({
                    "dir": dir.path().to_string_lossy(),
                    "use_captured_js": false,
                    "fetch_missing_chunks": false,
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["topology_updated"], false, "{}", res.content);
        assert!(
            value["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w.as_str().unwrap().contains("deleted")),
            "{}",
            res.content
        );
        assert!(
            !session_dir.join(format!("{session_id}.topology.json")).exists(),
            "deleted session topology must not be recreated"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_js_analyze_and_update_topology_keep_both_writes() {
        let dir = TempDir::new("js-analyze-topo-lock");
        std::fs::write(
            dir.path().join("app.js"),
            "const api = 'https://api.locktarget.test/v1'; fetch('/api/lock/check');",
        )
        .unwrap();
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = pool_for(dir.path(), traffic);
        let js_tool = JsAnalyzeTool::with_pool(pool);
        let topo_tool = crate::tools::update_topology::UpdateTopologyTool::new();
        let ctx = parent_ctx(dir.path(), "sess-topo-lock", 0, "main");

        let js_ctx = ctx.clone();
        let topo_ctx = ctx.clone();
        let js_call = js_tool.call(
            json!({
                "dir": dir.path().to_string_lossy(),
                "use_captured_js": false,
                "fetch_missing_chunks": false,
            }),
            &js_ctx,
        );
        let topo_call = topo_tool.call(
            json!({"nodes": [{"id": "host:lock-edge", "label": "LOCK", "kind": "host"}]}),
            &topo_ctx,
        );
        let (js_res, topo_res) = tokio::join!(js_call, topo_call);
        let js_res = js_res.unwrap();
        let topo_res = topo_res.unwrap();
        assert!(!js_res.is_error, "{}", js_res.content);
        assert!(!topo_res.is_error, "{}", topo_res.content);

        let stored = topology::load_topology(&dir.path().join("sessions"), "sess-topo-lock")
            .expect("topology persisted");
        assert!(
            stored.nodes.iter().any(|n| n.id == "host:lock-edge"),
            "update_topology node lost: {:?}",
            stored.nodes
        );
        assert!(
            stored.nodes.iter().any(|n| n.id == "domain:api.locktarget.test"),
            "js_analyze domain lost: {:?}",
            stored.nodes
        );
    }

    #[tokio::test]
    async fn batch_action_fetches_page_scripts_and_writes_sitemap_and_assets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let (status, ctype, body): (&str, &str, &str) = match path.as_str() {
                        "/entry" => (
                            "200 OK",
                            "text/html",
                            r#"<!doctype html><script src="/bundle.js"></script>"#,
                        ),
                        "/bundle.js" => (
                            "200 OK",
                            "application/javascript",
                            r#"const apiBase = "https://api.batch.test/v1"; fetch("/from-batch"); const ext = "https://other.test/x";"#,
                        ),
                        _ => ("404 Not Found", "text/plain", "not found"),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let dir = TempDir::new("js-analyze-batch");
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let pool = Arc::new(BrowserPool::new(
            BrowserManagerConfig { policy, ..Default::default() },
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let asset_store = Arc::new(crate::assets::AssetStore::new(crate::assets::AssetStoreConfig::default()));
        let _ = pool.install_assets_store(Arc::clone(&asset_store));
        let tool = JsAnalyzeTool::with_pool(Arc::clone(&pool));
        let ctx = parent_ctx(dir.path(), "sess-batch", 0, "main");
        let res = tool
            .call(
                json!({"action": "batch", "url": format!("{base}/entry"), "fetch_missing_chunks": false}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["action"], "batch");
        assert_eq!(value["scripts_analyzed"], 1, "{}", res.content);
        assert_eq!(value["pages_fetched"], 1, "{}", res.content);
        assert!(value["sitemap_endpoints_added"].as_u64().unwrap() >= 1, "{}", res.content);
        assert!(value["assets_written"].as_u64().unwrap() >= 2, "{}", res.content);

        let store = pool.sitemap_store();
        let summaries = store.site_summaries_filtered(None, Some("sess-batch"), None, None);
        let summary = summaries.iter().find(|s| s.origin == base).expect("batch site in sitemap");
        let eps = store.site_endpoints_snapshot(&summary.site_key);
        assert!(
            eps.iter().any(|e| e.path == "/from-batch"),
            "missing /from-batch in {:?}",
            eps.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
        );
        let (assets, _) = asset_store.list(&crate::assets::AssetFilter {
            session_id: Some("sess-batch".into()),
            limit: 100,
            ..Default::default()
        });
        assert!(
            assets.iter().any(|a| a.kind == crate::assets::AssetKind::Endpoint && a.value.contains("/from-batch")),
            "{assets:?}"
        );
        let sub = assets
            .iter()
            .find(|a| a.kind == crate::assets::AssetKind::Subdomain && a.value == "api.batch.test")
            .expect("subdomain asset from batch JS");
        assert_eq!(sub.sources[0].source, crate::assets::AssetSource::JsAnalysis);
        let endpoint_count = assets.iter().filter(|a| a.kind == crate::assets::AssetKind::Endpoint).count();

        // Out-of-scope batch entry page is rejected before any fetch and writes no assets.
        let scoped_ctx = crate::tools::contract::tool_ctx_with_test_scope(
            ctx.clone(),
            crate::scope::ScopePolicy {
                domains: vec!["allowed.test".into()],
                ..Default::default()
            },
        );
        let res = tool
            .call(
                json!({"action": "batch", "url": format!("{base}/entry"), "fetch_missing_chunks": false}),
                &scoped_ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error, "{}", res.content);
        assert!(res.content.contains("out of scope"), "{}", res.content);
        let (assets_after, _) = asset_store.list(&crate::assets::AssetFilter {
            session_id: Some("sess-batch".into()),
            kind: Some(crate::assets::AssetKind::Endpoint),
            limit: 100,
            ..Default::default()
        });
        assert_eq!(assets_after.len(), endpoint_count, "rejected batch must not write assets");
    }
}
