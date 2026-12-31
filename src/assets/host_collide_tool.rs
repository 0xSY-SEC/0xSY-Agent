//! Built-in `host_collide` tool: HOST collision discovery backed by
//! [`super::host_collide::run_host_collide`].

use super::host_collide::{
    HostCollideContext, HostCollideOptions, HostCollideResult, MAX_REQUESTS_LIMIT, MAX_TIMEOUT_MS,
    normalize_extra_host, normalize_probe_path, parse_host_collide_target, run_host_collide,
};
use crate::browser::BrowserPool;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;

pub const HOST_COLLIDE_TOOL_NAME: &str = "host_collide";

const HOST_COLLIDE_DESCRIPTION: &str = "Run a HOST collision scan: collect candidate Host values from the project/session's collected subdomains, target domains and IP/port combinations (plus explicit hosts), fetch the default-IP baseline over HTTP/HTTPS, then probe each candidate with Host, X-Forwarded-Host and X-Host using GET and HEAD on common paths. Responses differing from the baseline (status — especially 401/403 — body size/hash, redirect target, HTTPS certificate domains, page title/keywords) are grouped by response features and written to the asset inventory as virtual_host nodes. Only targets inside the project scope are requested; blocked/out-of-scope targets are reported. Caller project/session ownership cannot be widened by explicit parameters.";

const MAX_GROUPS_IN_TOOL: usize = 20;
const MAX_MATCHES_PER_GROUP_IN_TOOL: usize = 20;
const MAX_BASELINES_IN_TOOL: usize = 20;
const MAX_ERRORS_IN_TOOL: usize = 20;

/// Built-in `host_collide` tool.
pub struct HostCollideTool {
    pool: Option<Arc<BrowserPool>>,
    options: HostCollideOptions,
    use_options_verbatim: bool,
}

impl Default for HostCollideTool {
    fn default() -> Self {
        Self::new()
    }
}

impl HostCollideTool {
    pub fn new() -> Self {
        Self {
            pool: None,
            options: HostCollideOptions::default(),
            use_options_verbatim: false,
        }
    }

    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self {
            pool: Some(pool),
            options: HostCollideOptions::default(),
            use_options_verbatim: false,
        }
    }

    /// Test/custom wiring: explicit collision options (mock DNS resolver, rate limit, timeout).
    pub fn with_options(mut self, options: HostCollideOptions) -> Self {
        self.options = options;
        self.use_options_verbatim = true;
        self
    }
}

#[derive(Debug, Clone)]
pub(crate) struct HostCollideInput {
    pub(crate) targets: Vec<String>,
    pub(crate) hosts: Vec<String>,
    pub(crate) ports: Option<Vec<u16>>,
    pub(crate) paths: Option<Vec<String>>,
    pub(crate) max_requests: Option<usize>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) project_id: Option<String>,
    pub(crate) session_id: Option<String>,
}

fn non_empty_str(input: &Value, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn validate_string_field(input: &Value, key: &str, tool: &str) -> Result<(), String> {
    if let Some(value) = input.get(key).filter(|v| !v.is_null())
        && !value.is_string()
    {
        return Err(format!("{tool}: `{key}` must be a string"));
    }
    Ok(())
}

fn opt_u64(input: &Value, key: &str, min: u64, max: u64, tool: &str) -> Result<Option<u64>, String> {
    match input.get(key).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(value) => {
            let number = value
                .as_u64()
                .ok_or_else(|| format!("{tool}: `{key}` must be an integer between {min} and {max}"))?;
            if number < min || number > max {
                return Err(format!(
                    "{tool}: `{key}` must be an integer between {min} and {max}"
                ));
            }
            Ok(Some(number))
        }
    }
}

fn parse_string_array(input: &Value, key: &str, tool: &str) -> Result<Option<Vec<String>>, String> {
    match input.get(key).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(format!("{tool}: `{key}` must be an array of strings"));
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                out.push(trimmed.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("{tool}: `{key}` must be an array of strings")),
    }
}

pub(crate) fn parse_host_collide_input(input: &Value) -> Result<HostCollideInput, String> {
    const TOOL: &str = HOST_COLLIDE_TOOL_NAME;
    let Some(obj) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let targets_raw = match obj.get("targets") {
        Some(Value::Array(items)) if !items.is_empty() => items,
        Some(Value::Array(_)) => {
            return Err("`targets` must contain at least one IP or domain".to_string());
        }
        Some(_) => return Err("`targets` must be an array of IPs or domains".to_string()),
        None => return Err("`targets` is required (an array of IPs or domains)".to_string()),
    };
    let mut targets = Vec::new();
    for item in targets_raw {
        let Some(raw) = item.as_str() else {
            return Err("`targets` must be an array of strings".to_string());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("`targets` must not contain empty values".to_string());
        }
        parse_host_collide_target(trimmed)?;
        if !targets.contains(&trimmed.to_string()) {
            targets.push(trimmed.to_string());
        }
    }
    let mut hosts = Vec::new();
    for raw in parse_string_array(input, "hosts", TOOL)?.unwrap_or_default() {
        let normalized =
            normalize_extra_host(&raw).map_err(|e| e.trim_start_matches("host_collide: ").to_string())?;
        if !hosts.contains(&normalized) {
            hosts.push(normalized);
        }
    }
    let ports = match obj.get("ports").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::Array(items)) => {
            let mut out: Vec<u16> = Vec::new();
            for item in items {
                let Some(number) = item.as_u64() else {
                    return Err("`ports` must be an array of integers between 1 and 65535".to_string());
                };
                if !(1..=65535).contains(&number) {
                    return Err("`ports` must be an array of integers between 1 and 65535".to_string());
                }
                let port = number as u16;
                if !out.contains(&port) {
                    out.push(port);
                }
            }
            if out.is_empty() { None } else { Some(out) }
        }
        Some(_) => return Err("`ports` must be an array of integers between 1 and 65535".to_string()),
    };
    let paths = match parse_string_array(input, "paths", TOOL)? {
        None => None,
        Some(list) if list.is_empty() => None,
        Some(list) => {
            let mut out: Vec<String> = Vec::new();
            for raw in list {
                let path = normalize_probe_path(&raw)?;
                if !out.contains(&path) {
                    out.push(path);
                }
            }
            Some(out)
        }
    };
    let max_requests = opt_u64(input, "max_requests", 1, MAX_REQUESTS_LIMIT as u64, TOOL)?
        .map(|value| value as usize);
    let timeout_ms = opt_u64(input, "timeout_ms", 1_000, MAX_TIMEOUT_MS, TOOL)?;
    for key in ["project_id", "session_id"] {
        validate_string_field(input, key, TOOL)?;
    }
    Ok(HostCollideInput {
        targets,
        hosts,
        ports,
        paths,
        max_requests,
        timeout_ms,
        project_id: non_empty_str(input, "project_id"),
        session_id: non_empty_str(input, "session_id"),
    })
}

/// Resolve the effective `(project_id, session_id)` for an asset tool call. Caller ownership is
/// a hard filter: explicit parameters that differ from the caller's value are rejected.
fn resolve_owner(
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

/// Resolve the effective request rate: `OXSY_ASSET_RATE_PER_SEC` (float env override, existing
/// behavior) wins, then the `asset_rate_per_sec` config item, then the default 20 req/s.
fn resolved_rate_per_sec(cwd: &std::path::Path) -> f64 {
    if let Some(rate) = std::env::var("OXSY_ASSET_RATE_PER_SEC")
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|rate| rate.is_finite() && *rate > 0.0)
    {
        return rate;
    }
    match crate::config::Config::load(cwd) {
        Ok(cfg) if cfg.asset_rate_per_sec > 0 => cfg.asset_rate_per_sec as f64,
        _ => super::DEFAULT_RATE_LIMIT_PER_SEC,
    }
}

fn tool_result_json(result: &HostCollideResult) -> (Value, bool) {
    let groups_truncated = result.groups.len() > MAX_GROUPS_IN_TOOL;
    let mut groups: Vec<Value> = Vec::new();
    for group in result.groups.iter().take(MAX_GROUPS_IN_TOOL) {
        let mut value = serde_json::to_value(group).unwrap_or_else(|_| json!({}));
        if let Some(matches) = value.get_mut("matches").and_then(Value::as_array_mut)
            && matches.len() > MAX_MATCHES_PER_GROUP_IN_TOOL
        {
            matches.truncate(MAX_MATCHES_PER_GROUP_IN_TOOL);
        }
        groups.push(value);
    }
    let baselines_truncated = result.baselines.len() > MAX_BASELINES_IN_TOOL;
    let errors_truncated = result.errors.len() > MAX_ERRORS_IN_TOOL;
    let truncated = result.truncated || groups_truncated || baselines_truncated || errors_truncated;
    let mut output = json!({
        "ok": result.ok,
        "targets": result.targets,
        "ips": result.ips,
        "requests_sent": result.requests_sent,
        "total_requests": result.requests_sent,
        "max_requests": result.max_requests,
        "truncated": truncated,
        "cancelled": result.cancelled,
        "group_count": result.group_count,
        "groups": groups,
        "baselines": result.baselines.iter().take(MAX_BASELINES_IN_TOOL).collect::<Vec<_>>(),
        "skipped": result.skipped,
        "errors": result.errors.iter().take(MAX_ERRORS_IN_TOOL).collect::<Vec<_>>(),
        "warnings": result.warnings,
        "assets_written": result.assets_written,
        "asset_kind": "virtual_host",
    });
    if truncated {
        output["hint"] = json!(
            "结果列表过长已截断；完整命中站点已写入资产库，请使用 asset_query 查看（kind=virtual_host）"
        );
    }
    (output, truncated)
}

fn bounded_tool_text(mut value: Value, max_chars: usize) -> String {
    let max_chars = max_chars.max(1_000);
    loop {
        let text = serde_json::to_string(&value).unwrap_or_else(|_| "{\"ok\":false}".to_string());
        if text.chars().count() <= max_chars {
            return text;
        }
        let mut shrunk = false;
        for key in ["groups", "baselines", "errors", "skipped"] {
            let len = value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| items.len())
                .unwrap_or(0);
            if len == 0 {
                continue;
            }
            let new_len = if len > 1 { len / 2 } else { 0 };
            if let Some(items) = value.get_mut(key).and_then(Value::as_array_mut) {
                items.truncate(new_len);
            }
            value["truncated"] = json!(true);
            value["hint"] = json!(
                "结果列表过长已截断；完整命中站点已写入资产库，请使用 asset_query 查看（kind=virtual_host）"
            );
            shrunk = true;
            break;
        }
        if !shrunk {
            return text;
        }
    }
}

#[async_trait]
impl Tool for HostCollideTool {
    fn name(&self) -> &str {
        HOST_COLLIDE_TOOL_NAME
    }

    fn description(&self) -> &str {
        HOST_COLLIDE_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "targets": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "目标 IP 或域名列表（必填；必须是授权范围内的目标）"
                },
                "hosts": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "额外的候选 Host 列表"
                },
                "ports": {
                    "type": "array",
                    "items": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "description": "要探测的端口列表（默认 80、443）"
                },
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "要探测的路径列表（默认 /、/admin、/login、/api）"
                },
                "max_requests": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_REQUESTS_LIMIT,
                    "description": "单次任务最大 HTTP 请求数（默认 600，上限 2000）"
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 1000,
                    "maximum": MAX_TIMEOUT_MS,
                    "description": "单次请求超时毫秒（默认 8000）"
                },
                "project_id": { "type": "string", "description": "项目归属（默认取调用者项目；不能与调用者归属不一致）" },
                "session_id": { "type": "string", "description": "会话归属（默认取调用者会话；不能与调用者归属不一致）" }
            },
            "required": ["targets"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        // Writes hit virtual-host assets into the asset store.
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_host_collide_input(input).map(|_| ())
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let args = match parse_host_collide_input(&input) {
            Ok(args) => args,
            Err(msg) => return Ok(ToolResult::error(format!("host_collide: {msg}"))),
        };
        let (project_id, session_id) = match resolve_owner(ctx, &input, HOST_COLLIDE_TOOL_NAME) {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let pool = match super::tool::resolve_shared_pool(self.pool.as_ref(), ctx, HOST_COLLIDE_TOOL_NAME) {
            Ok(pool) => pool,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let mut options = self.options.clone();
        if !self.use_options_verbatim {
            options.rate_per_sec = resolved_rate_per_sec(&ctx.cwd);
        }
        options.targets = args.targets;
        options.hosts = args.hosts;
        if let Some(ports) = args.ports {
            options.ports = ports;
        }
        if let Some(paths) = args.paths {
            options.paths = paths;
        }
        if let Some(max_requests) = args.max_requests {
            options.max_requests = max_requests;
        }
        if let Some(timeout_ms) = args.timeout_ms {
            options.timeout_ms = timeout_ms;
        }
        options.cancel_flag = ctx.cancel_flag();
        options.auto_add_dictionary = super::dictionary::auto_add_dictionary_enabled(&ctx.cwd);
        let scope = super::tool::domain_collect_scope(
            ctx,
            project_id.as_deref(),
            session_id.as_deref(),
        )
        .map(|scope| scope.as_ref().clone());
        let collide_ctx = HostCollideContext {
            assets: pool.assets_store(),
            policy: pool.policy_config(),
            scope,
            project_id,
            session_id,
        };
        match run_host_collide(collide_ctx, options, None).await {
            Ok(result) => {
                let (value, _truncated) = tool_result_json(&result);
                let text = bounded_tool_text(value, ctx.max_result_size_chars);
                let summary = if result.cancelled {
                    format!(
                        "host_collide: {} · cancelled after {} requests",
                        result.targets.join(","),
                        result.requests_sent
                    )
                } else {
                    format!(
                        "host_collide: {} target(s) · {} requests · {} groups",
                        result.targets.len(),
                        result.requests_sent,
                        result.group_count
                    )
                };
                Ok(ToolResult::ok(text).with_summary(summary))
            }
            Err(msg) => Ok(ToolResult::error(format!("host_collide: {msg}"))
                .with_summary("host_collide: failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::{
        AssetFilter, AssetKind, AssetStore, AssetStoreConfig,
    };
    use crate::browser::BrowserManagerConfig;
    use crate::scope::ScopePolicy;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use crate::tools::contract::tool_ctx_with_test_scope;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::Response;
    use serde_json::json;
    use std::sync::Arc;

    fn ctx_for(
        dir: &TempDir,
        project: Option<&str>,
        session: Option<&str>,
    ) -> ToolContext {
        ToolContext {
            caller_id: Some("main".to_string()),
            session_id: session.map(str::to_string),
            project_id: project.map(str::to_string),
            cwd: dir.path().to_path_buf(),
            bash_timeout_ms: 5_000,
            max_result_size_chars: 60_000,
            tool_output_dir: dir.path().join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            traffic: None,
        }
    }

    fn pool_with_store(dir: &TempDir) -> (Arc<BrowserPool>, Arc<AssetStore>) {
        let traffic = Arc::new(TrafficStore::new(TrafficConfig::default()));
        let pool = Arc::new(BrowserPool::new(
            BrowserManagerConfig {
                policy: crate::browser::policy::BrowserPolicyConfig {
                    block_private: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            traffic,
            dir.path().join("profiles"),
            dir.path().join("screenshots"),
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(pool.install_assets_store(Arc::clone(&store)));
        (pool, store)
    }

    fn fast_options() -> HostCollideOptions {
        HostCollideOptions {
            rate_per_sec: 1_000.0,
            timeout_ms: 2_000,
            max_requests: 300,
            ..Default::default()
        }
    }

    #[test]
    fn schema_and_input_validation() {
        let tool = HostCollideTool::new();
        let schema = tool.input_schema();
        assert_eq!(schema["required"], json!(["targets"]));
        for key in ["targets", "hosts", "ports", "paths", "max_requests", "project_id", "session_id"] {
            assert!(schema["properties"].get(key).is_some(), "missing {key}");
        }
        assert!(!tool.is_read_only(&json!({"targets": ["127.0.0.1"]})));
        assert_eq!(tool.name(), "host_collide");
        let dir = TempDir::new("host-collide-tool-validate");
        let ctx = ctx_for(&dir, None, None);
        assert!(tool.validate_input(&json!({"targets": ["example.com"]}), &ctx).is_ok());
        for bad in [
            json!({}),
            json!({"targets": []}),
            json!({"targets": "example.com"}),
            json!({"targets": ["bad target"]}),
            json!({"targets": ["example.com"], "ports": [0]}),
            json!({"targets": ["example.com"], "ports": ["80"]}),
            json!({"targets": ["example.com"], "hosts": ["evil\r\nX: 1"]}),
            json!({"targets": ["example.com"], "max_requests": 0}),
            json!({"targets": ["example.com"], "max_requests": MAX_REQUESTS_LIMIT + 1}),
            json!({"targets": ["example.com"], "paths": ["/a b"]}),
        ] {
            assert!(tool.validate_input(&bad, &ctx).is_err(), "should reject {bad}");
        }
    }

    #[tokio::test]
    async fn caller_ownership_is_a_hard_filter() {
        let dir = TempDir::new("host-collide-tool-owner");
        let (pool, _store) = pool_with_store(&dir);
        let tool = HostCollideTool::with_pool(Arc::clone(&pool)).with_options(fast_options());
        let ctx = ctx_for(&dir, Some("proj-caller"), Some("sess-caller"));
        // Explicit project/session mismatch -> error before any network work.
        let res = tool
            .call(
                json!({"targets": ["127.0.0.1"], "project_id": "proj-other"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("outside the caller's project scope"), "{}", res.content);
        let res = tool
            .call(
                json!({"targets": ["127.0.0.1"], "session_id": "sess-other"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("outside the caller's session scope"), "{}", res.content);

        // Matching explicit ownership passes ownership validation; out-of-scope target is
        // skipped without network requests.
        let scoped_ctx = tool_ctx_with_test_scope(
            ctx,
            ScopePolicy {
                domains: vec!["allowed.test".into()],
                ..Default::default()
            },
        );
        let res = tool
            .call(
                json!({
                    "targets": ["127.0.0.1"],
                    "hosts": ["a.allowed.test"],
                    "ports": [1],
                    "paths": ["/"],
                    "project_id": "proj-caller",
                    "session_id": "sess-caller"
                }),
                &scoped_ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["requests_sent"], 0);
        assert!(value["skipped"].as_array().is_some_and(|s| !s.is_empty()), "{value}");
    }

    async fn start_mock_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(
            move |method: axum::http::Method, _uri: axum::http::Uri, headers: HeaderMap| async move {
                let host = headers
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let body = if host.split(':').next() == Some("vhost.example.test") {
                    "<title>VHost</title>custom virtual host"
                } else {
                    "<title>Default</title>default"
                };
                let builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/html");
                if method == axum::http::Method::HEAD {
                    builder.body(Body::empty()).unwrap()
                } else {
                    builder.body(Body::from(body)).unwrap()
                }
            },
        );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn tool_writes_virtual_host_assets_and_reports_counts() {
        let dir = TempDir::new("host-collide-tool-run");
        let (addr, handle) = start_mock_server().await;
        let (pool, store) = pool_with_store(&dir);
        let tool = HostCollideTool::with_pool(Arc::clone(&pool)).with_options(fast_options());
        let ctx = ctx_for(&dir, Some("proj-a"), Some("sess-a"));
        let res = tool
            .call(
                json!({
                    "targets": [addr.ip().to_string()],
                    "hosts": ["vhost.example.test"],
                    "ports": [addr.port()],
                    "paths": ["/"],
                    "max_requests": 100
                }),
                &ctx,
            )
            .await
            .unwrap();
        handle.abort();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert!(value["requests_sent"].as_u64().unwrap() > 0, "{value}");
        assert!(value["group_count"].as_u64().unwrap() >= 1, "{value}");
        assert!(value["groups"].as_array().unwrap().iter().any(|g| g["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h == "vhost.example.test")), "{value}");
        assert_eq!(value["asset_kind"], "virtual_host");
        let (nodes, _) = store.list(&AssetFilter {
            kind: Some(AssetKind::VirtualHost),
            project_id: Some("proj-a".into()),
            session_id: Some("sess-a".into()),
            limit: 50,
            ..Default::default()
        });
        assert!(nodes.iter().any(|n| n.value == "vhost.example.test"), "{nodes:?}");
    }

    #[tokio::test]
    async fn explicit_project_loads_project_scope_when_caller_unscoped() {
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("host-collide-tool-explicit-scope")
                .await;
        let dir = TempDir::new("host-collide-tool-explicit-scope");
        let session_dir = crate::session::default_session_dir();
        let project = crate::projects::ProjectStore::open(&session_dir)
            .create(&crate::projects::ProjectInput {
                name: "Scoped Host Collide Project".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: Some(ScopePolicy {
                    cidrs: vec!["10.0.0.0/24".into()],
                    ..Default::default()
                }),
            })
            .unwrap();
        let (addr, handle) = start_mock_server().await;
        let (pool, store) = pool_with_store(&dir);
        let tool = HostCollideTool::with_pool(Arc::clone(&pool)).with_options(fast_options());
        // Caller has no project/session ownership; explicit project_id must still load its scope.
        let ctx = ctx_for(&dir, None, None);
        let res = tool
            .call(
                json!({
                    "targets": [addr.ip().to_string()],
                    "hosts": ["a.allowed.test"],
                    "ports": [addr.port()],
                    "paths": ["/"],
                    "max_requests": 100,
                    "project_id": project.id
                }),
                &ctx,
            )
            .await
            .unwrap();
        handle.abort();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(
            value["requests_sent"], 0,
            "out-of-scope target must not be probed with the explicit project's scope: {value}"
        );
        assert!(
            value["skipped"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["reason"].as_str().unwrap_or("").contains("out of scope")),
            "{value}"
        );
        let (nodes, _) = store.list(&AssetFilter {
            kind: Some(AssetKind::VirtualHost),
            project_id: Some(project.id.clone()),
            limit: 20,
            ..Default::default()
        });
        assert!(nodes.is_empty(), "no virtual_host asset for skipped target: {nodes:?}");
    }

    #[test]
    fn long_result_is_truncated_with_asset_query_hint() {
        let mut groups = Vec::new();
        for i in 0..30 {
            groups.push(super::super::host_collide::HostCollideGroup {
                target: "127.0.0.1".into(),
                ip: "127.0.0.1".into(),
                scheme: "http".into(),
                port: 80,
                features: super::super::host_collide::HostCollideFeature {
                    status: 200,
                    body_size: i,
                    body_hash: format!("hash{i}"),
                    redirect_target: None,
                    cert_domains: vec![],
                    title: Some(format!("title {i}")),
                    keywords: vec![],
                },
                baseline: super::super::host_collide::HostCollideFeature {
                    status: 200,
                    body_size: 0,
                    body_hash: "base".into(),
                    redirect_target: None,
                    cert_domains: vec![],
                    title: None,
                    keywords: vec![],
                },
                differences: vec!["body_hash".into()],
                hosts: vec![format!("h{i}.test")],
                headers: vec!["Host".into()],
                matches: vec![],
            });
        }
        let result = HostCollideResult {
            ok: true,
            targets: vec!["127.0.0.1".into()],
            ips: vec!["127.0.0.1".into()],
            requests_sent: 100,
            max_requests: 100,
            truncated: false,
            cancelled: false,
            group_count: groups.len(),
            groups,
            baselines: Vec::new(),
            skipped: Vec::new(),
            errors: Vec::new(),
            warnings: Vec::new(),
            assets_written: 30,
            queried_at: 1,
        };
        let (value, truncated) = tool_result_json(&result);
        assert!(truncated);
        assert_eq!(value["groups"].as_array().unwrap().len(), MAX_GROUPS_IN_TOOL);
        assert!(value["hint"].as_str().unwrap().contains("asset_query"));
        let text = bounded_tool_text(value, 2_000);
        assert!(text.len() <= 4_000, "bounded output too large: {}", text.len());
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["truncated"], true);
        assert!(parsed["hint"].as_str().unwrap().contains("asset_query"));
    }
}
