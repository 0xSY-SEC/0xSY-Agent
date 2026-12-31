//! 内置工具 `port_scan`：调用 naabu 做 Shodan 公开端口导入与授权范围内地址的主动端口验证。
//!
//! 工具实现只放在本文件；注册（追加到 `src/tools/builtin.rs` 末尾并同步单测/README）由
//! 负责核心/工具列表的同事完成。
//!
//! - 调用者的 `project_id` / `session_id` 是硬性过滤，显式入参不一致时返回错误；
//! - 主动扫描只针对授权范围内的地址（授权域名解析出的 IP 或授权网段）；范围外地址只列出并
//!   标注未验证，不主动扫描——范围外地址的验证只能由用户在界面上确认后发起（工具入参不提供
//!   该开关，工具路径固定 `verify_out_of_scope=false`）；
//! - 结果写入资产数据层，模型输出只包含解析后的计数和截断列表，不包含 naabu 原始输出；
//! - 未安装 naabu 时返回明确的安装提示，不自动下载安装。

use super::port_scan::{
    DEFAULT_MAX_HOSTS, MAX_HOSTS_HARD_LIMIT, NAABU_BIN_ENV, NaabuExecutor, PortScanOptions,
    PortScanRecord, PortScanSummary, SystemNaabu, parse_port_scan_tool_input, run_port_scan,
};
use super::{AssetStore, DEFAULT_RATE_LIMIT_PER_SEC};
use crate::browser::BrowserPool;
use crate::config::Config;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::Arc;

/// 工具名称。
pub const PORT_SCAN_TOOL_NAME: &str = "port_scan";

const MAX_RESULT_CHARS: usize = 24_000;
const LIST_LIMIT: usize = 50;
const TRUNCATED_HINT: &str = "列表过长已截断，请使用 asset_query 查看完整结果";

const DESCRIPTION: &str = "端口扫描（naabu，仅 WSL/Linux）：mode=import 从 Shodan InternetDB 导入已公开端口（不需要 API Key，写入 port_service 资产并标注未验证）；mode=verify 对授权范围内地址主动扫描确认端口是否仍开放（关闭的端口不删除，标记为 closed 并记录确认时间）；mode=both 先导入再验证。主动扫描仅限授权范围内的域名解析 IP 与授权网段；范围外地址只列出并标注未验证，不主动扫描。范围外地址的验证只能由用户在界面上确认后发起（本工具不提供开启范围外扫描的参数）。未安装 naabu 时返回安装提示（不自动下载）。调用者 project_id/session_id 归属不可放宽。";

fn non_empty_str(input: &Value, key: &str) -> Option<String> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// 调用者 project_id / session_id 硬性过滤：显式传入值不一致时返回错误。
fn resolve_owner(
    ctx: &ToolContext,
    input: &Value,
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
            "port_scan: project_id `{explicit}` is outside the caller's project scope (caller project `{caller}`)"
        ));
    }
    if let (Some(caller), Some(explicit)) = (caller_session.as_deref(), explicit_session.as_deref())
        && caller != explicit
    {
        return Err(format!(
            "port_scan: session_id `{explicit}` is outside the caller's session scope (caller session `{caller}`)"
        ));
    }
    Ok((
        caller_project.or(explicit_project),
        caller_session.or(explicit_session),
    ))
}

fn resolve_rate_per_sec(ctx: &ToolContext) -> f64 {
    if let Some(rate) = std::env::var("OXSY_ASSET_RATE_PER_SEC")
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|rate| rate.is_finite() && *rate > 0.0)
    {
        return rate;
    }
    if let Ok(cfg) = Config::load(&ctx.cwd)
        && cfg.asset_rate_per_sec > 0
    {
        return cfg.asset_rate_per_sec as f64;
    }
    DEFAULT_RATE_LIMIT_PER_SEC
}

/// 构造模型可见结果：只包含计数与截断后的结构化列表。
fn summary_json(summary: &PortScanSummary, limit: usize) -> Value {
    let unverified_shown: Vec<&String> = summary.unverified_addresses.iter().take(limit).collect();
    let open_shown: Vec<&PortScanRecord> = summary.open_ports.iter().take(limit).collect();
    let closed_shown: Vec<&PortScanRecord> = summary.closed_ports.iter().take(limit).collect();
    let truncated = summary.truncated
        || summary.unverified_addresses.len() > unverified_shown.len()
        || summary.open_ports.len() > open_shown.len()
        || summary.closed_ports.len() > closed_shown.len();
    json!({
        "ok": true,
        "mode": summary.mode,
        "imported": summary.imported,
        "verified": summary.verified,
        "open": summary.open,
        "closed": summary.closed,
        "unverified": summary.unverified,
        "unverified_addresses": unverified_shown,
        "open_ports": open_shown,
        "closed_ports": closed_shown,
        "truncated": truncated,
        "hint": if truncated { Some(TRUNCATED_HINT) } else { None },
        "messages": summary.messages,
    })
}

fn bounded(mut value: Value, max_chars: usize) -> String {
    loop {
        let text = serde_json::to_string(&value).unwrap_or_else(|_| "{\"ok\":true}".to_string());
        if text.chars().count() <= max_chars {
            return text;
        }
        let mut shrunk = false;
        for key in ["open_ports", "closed_ports", "unverified_addresses", "messages"] {
            let len = value
                .get(key)
                .and_then(Value::as_array)
                .map(|arr| arr.len())
                .unwrap_or(0);
            if len > 0 {
                if let Some(arr) = value.get_mut(key).and_then(Value::as_array_mut) {
                    arr.truncate(len / 2);
                }
                shrunk = true;
            }
        }
        if !shrunk {
            return text;
        }
        value["truncated"] = json!(true);
        value["hint"] = json!(TRUNCATED_HINT);
    }
}

/// 内置 `port_scan` 工具。
pub struct PortScanTool {
    pool: Option<Arc<BrowserPool>>,
    executor: Option<Arc<dyn NaabuExecutor>>,
}

impl Default for PortScanTool {
    fn default() -> Self {
        Self::new()
    }
}

impl PortScanTool {
    /// 生产构造：默认使用系统 `naabu` 可执行文件（PATH 或 `OXSY_NAABU_BIN`）。
    pub fn new() -> Self {
        Self { pool: None, executor: None }
    }

    /// 绑定浏览器池（共享资产数据层）。
    pub fn with_pool(pool: Arc<BrowserPool>) -> Self {
        Self { pool: Some(pool), executor: None }
    }

    /// 替换外部命令执行器（测试/嵌入使用；默认 [`SystemNaabu`]）。
    pub fn with_executor(mut self, executor: Arc<dyn NaabuExecutor>) -> Self {
        self.executor = Some(executor);
        self
    }

    fn executor(&self) -> Arc<dyn NaabuExecutor> {
        self.executor
            .clone()
            .unwrap_or_else(|| Arc::new(SystemNaabu::new()))
    }

    fn assets_store(&self, ctx: &ToolContext) -> Result<Arc<AssetStore>, String> {
        let pool = super::tool::resolve_shared_pool(self.pool.as_ref(), ctx, PORT_SCAN_TOOL_NAME)?;
        Ok(pool.assets_store())
    }
}

#[async_trait]
impl Tool for PortScanTool {
    fn name(&self) -> &str {
        PORT_SCAN_TOOL_NAME
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "targets": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": MAX_HOSTS_HARD_LIMIT,
                    "description": "目标列表（域名、IP 或 CIDR 网段）；不传时使用已导入的地址（资产库中的 port_service 记录）。"
                },
                "ports": {
                    "type": "string",
                    "description": "端口列表，如 \"80,443,1000-2000\"；不传时 verify 优先使用该地址已导入的端口，否则使用常用端口。"
                },
                "mode": {
                    "type": "string",
                    "enum": ["import", "verify", "both"],
                    "description": "import=Shodan 公开端口导入；verify=主动验证；both=先导入再验证。"
                },
                "max_hosts": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_HOSTS_HARD_LIMIT,
                    "default": DEFAULT_MAX_HOSTS,
                    "description": "本次任务允许处理的最大地址数量（有上限）。"
                },
                "project_id": {
                    "type": "string",
                    "description": "项目归属（默认取调用者项目；不能与调用者归属不一致）。"
                },
                "session_id": {
                    "type": "string",
                    "description": "会话归属（默认取调用者会话；不能与调用者归属不一致）。"
                }
            },
            "required": ["mode"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        // Writes port_service assets to the asset data layer.
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        // External port scanning; run sequentially.
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        parse_port_scan_tool_input(input).map(|_| ()).map_err(|e| format!("port_scan: {e}"))
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        let parsed = match parse_port_scan_tool_input(&input) {
            Ok(parsed) => parsed,
            Err(msg) => return Ok(ToolResult::error(format!("port_scan: {msg}"))),
        };
        let (project_id, session_id) = match resolve_owner(ctx, &input) {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let store = match self.assets_store(ctx) {
            Ok(store) => store,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let executor = self.executor();
        let policy = super::tool::resolve_shared_pool(self.pool.as_ref(), ctx, PORT_SCAN_TOOL_NAME)
            .map(|pool| pool.policy_config())
            .unwrap_or_default();
        let scope = super::tool::domain_collect_scope(
            ctx,
            project_id.as_deref(),
            session_id.as_deref(),
        );
        let options = PortScanOptions {
            targets: parsed.targets,
            ports: parsed.ports,
            mode: parsed.mode,
            // Tool path can never enable out-of-scope scanning; only the HTTP flow after UI
            // confirmation may set this flag.
            verify_out_of_scope: false,
            max_hosts: parsed.max_hosts,
            rate_per_sec: resolve_rate_per_sec(ctx),
            project_id,
            session_id,
            scope: scope.map(|scope| scope.as_ref().clone()),
            policy,
            cancel_flag: ctx.cancel_flag(),
            progress: None,
        };
        let max_chars = if ctx.max_result_size_chars == 0 {
            MAX_RESULT_CHARS
        } else {
            ctx.max_result_size_chars.min(MAX_RESULT_CHARS)
        };
        match run_port_scan(&store, executor.as_ref(), &options).await {
            Ok(summary) => {
                let value = summary_json(&summary, LIST_LIMIT);
                let text = bounded(value, max_chars);
                let summary_line = format!(
                    "port_scan: {} · imported {}, verified {}, open {}, closed {}, unverified {}",
                    summary.mode,
                    summary.imported,
                    summary.verified,
                    summary.open,
                    summary.closed,
                    summary.unverified
                );
                Ok(ToolResult::ok(text).with_summary(summary_line))
            }
            Err(err) => Ok(ToolResult::error(format!("port_scan: {err}"))),
        }
    }
}

/// 供测试/嵌入使用的辅助：构造默认系统执行器（读取 `OXSY_NAABU_BIN`）。
pub fn default_executor() -> Arc<dyn NaabuExecutor> {
    Arc::new(SystemNaabu::new())
}

/// 供诊断提示使用：naabu 二进制路径覆盖环境变量名。
pub fn naabu_bin_env_name() -> &'static str {
    NAABU_BIN_ENV
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::{
        AssetDraft, AssetFilter, AssetKind, AssetSource, AssetSourceRecord, AssetStoreConfig,
        port_scan::{NaabuError, NaabuOutput, NaabuRequest, NaabuScanKind},
    };
    use crate::browser::BrowserManagerConfig;
    use crate::scope::ScopePolicy;
    use crate::tools::contract::tool_ctx_with_test_scope;
    use crate::traffic::{TrafficConfig, TrafficStore};
    use serde_json::Value;
    use std::path::Path;
    use std::sync::Mutex;

    #[derive(Default)]
    struct ToolFakeNaabu {
        passive: Mutex<String>,
        active: Mutex<String>,
        calls: Mutex<Vec<(NaabuScanKind, Vec<String>, Option<String>)>>,
        error: Mutex<Option<NaabuError>>,
    }

    impl ToolFakeNaabu {
        fn new(passive: &str, active: &str) -> Arc<Self> {
            Arc::new(Self {
                passive: Mutex::new(passive.to_string()),
                active: Mutex::new(active.to_string()),
                calls: Mutex::new(Vec::new()),
                error: Mutex::new(None),
            })
        }

        fn set_active(&self, stdout: &str) {
            *self.active.lock().unwrap_or_else(|p| p.into_inner()) = stdout.to_string();
        }

        fn calls(&self) -> Vec<(NaabuScanKind, Vec<String>, Option<String>)> {
            self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }
    }

    #[async_trait]
    impl NaabuExecutor for ToolFakeNaabu {
        async fn run(&self, request: NaabuRequest) -> Result<NaabuOutput, NaabuError> {
            if let Some(err) = self.error.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                return Err(err);
            }
            self.calls.lock().unwrap_or_else(|p| p.into_inner()).push((
                request.kind,
                request.hosts.clone(),
                request.ports.clone(),
            ));
            let stdout = match request.kind {
                NaabuScanKind::Passive => self.passive.lock().unwrap_or_else(|p| p.into_inner()).clone(),
                NaabuScanKind::Active => self.active.lock().unwrap_or_else(|p| p.into_inner()).clone(),
            };
            Ok(NaabuOutput { stdout, stderr: String::new() })
        }
    }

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

    fn pool_with_store(dir: &Path) -> (Arc<BrowserPool>, Arc<AssetStore>) {
        let pool = Arc::new(BrowserPool::new(
            BrowserManagerConfig {
                policy: crate::browser::policy::BrowserPolicyConfig {
                    block_private: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(TrafficStore::new(TrafficConfig::default())),
            dir.join("profiles"),
            dir.join("screenshots"),
        ));
        let store = Arc::new(AssetStore::new(AssetStoreConfig::default()));
        assert!(pool.install_assets_store(Arc::clone(&store)));
        (pool, store)
    }

    fn scoped_ctx(
        dir: &Path,
        project: &str,
        session: &str,
        cidrs: &[&str],
    ) -> ToolContext {
        let ctx = ctx_for(dir, Some(project), Some(session));
        tool_ctx_with_test_scope(
            ctx,
            ScopePolicy {
                cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
                ..ScopePolicy::default()
            },
        )
    }

    fn seed_port(
        store: &AssetStore,
        ip: &str,
        port: u16,
        status: &str,
        verified: bool,
        project: &str,
        session: &str,
    ) {
        let attrs = serde_json::json!({
            "ip": ip,
            "port": port,
            "status": status,
            "verified": verified,
        });
        let draft = AssetDraft::new(
            AssetKind::PortService,
            format!("{ip}:{port}"),
            AssetSourceRecord::new(AssetSource::PortScan, Some("shodan"), "seed"),
        )
        .with_attributes(attrs.as_object().cloned().unwrap_or_default())
        .with_owner(Some(project.to_string()), Some(session.to_string()));
        store.upsert(draft).unwrap();
    }

    fn port_nodes(store: &AssetStore, project: &str, session: &str) -> Vec<crate::assets::AssetNode> {
        store
            .list(&AssetFilter {
                kind: Some(AssetKind::PortService),
                project_id: Some(project.to_string()),
                session_id: Some(session.to_string()),
                limit: 200,
                ..Default::default()
            })
            .0
    }

    #[test]
    fn schema_and_validation() {
        let tool = PortScanTool::new();
        assert_eq!(tool.name(), "port_scan");
        assert!(!tool.description().is_empty());
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], serde_json::json!(["mode"]));
        let mode_enum = schema["properties"]["mode"]["enum"].as_array().unwrap();
        assert_eq!(
            mode_enum,
            &vec![
                serde_json::json!("import"),
                serde_json::json!("verify"),
                serde_json::json!("both")
            ]
        );
        for key in ["targets", "ports", "max_hosts", "project_id", "session_id"] {
            assert!(schema["properties"].get(key).is_some(), "schema missing {key}");
        }
        // The model cannot enable out-of-scope scanning: the parameter is absent from the schema.
        assert!(schema["properties"].get("verify_out_of_scope").is_none());
        assert!(!tool.description().contains("verify_out_of_scope=true"));
        assert!(!tool.is_read_only(&serde_json::json!({"mode": "import"})));
        assert!(!tool.is_concurrency_safe(&serde_json::json!({"mode": "import"})));

        let dir = TempDir::new("port-scan-tool-validate");
        let ctx = ctx_for(dir.path(), Some("p1"), Some("s1"));
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"mode": "scan"}),
            serde_json::json!({"mode": "verify", "targets": ["10.0.0.5;id"]}),
            serde_json::json!({"mode": "verify", "ports": "80;id"}),
            serde_json::json!({"mode": "verify", "max_hosts": 0}),
            serde_json::json!({"mode": "verify", "max_hosts": MAX_HOSTS_HARD_LIMIT + 1}),
            serde_json::json!({"mode": "verify", "project_id": 1}),
        ] {
            assert!(tool.validate_input(&bad, &ctx).is_err(), "should reject {bad}");
        }
        assert!(tool
            .validate_input(
                &serde_json::json!({
                    "mode": "verify",
                    "targets": ["10.0.0.5", "10.0.0.0/24", "example.com"],
                    "ports": "80,443",
                    "max_hosts": 32
                }),
                &ctx
            )
            .is_ok());
    }

    #[tokio::test]
    async fn import_tool_writes_assets_and_returns_counts() {
        let dir = TempDir::new("port-scan-tool-import");
        let (pool, store) = pool_with_store(dir.path());
        let fake = ToolFakeNaabu::new(
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n{\"ip\":\"203.0.113.9\",\"port\":8080}\n",
            "",
        );
        let tool = PortScanTool::with_pool(Arc::clone(&pool)).with_executor(fake.clone());
        let ctx = scoped_ctx(dir.path(), "p1", "s1", &["10.0.0.0/24"]);
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "import",
                    "targets": ["10.0.0.5", "203.0.113.9"]
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(!res.content.contains("{\"ip\""), "raw naabu output must not be exposed: {}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["mode"], "import");
        assert_eq!(v["imported"], 2);
        assert_eq!(v["verified"], 0);
        assert_eq!(v["open"], 0);
        assert_eq!(v["closed"], 0);
        assert_eq!(v["unverified"], 1);
        assert_eq!(v["unverified_addresses"], serde_json::json!(["203.0.113.9"]));
        assert_eq!(v["truncated"], false);

        let nodes = port_nodes(&store, "p1", "s1");
        assert_eq!(nodes.len(), 2);
        let node = nodes.iter().find(|n| n.value == "10.0.0.5:443").unwrap();
        assert_eq!(node.attributes["status"], "unverified");
        assert_eq!(node.sources[0].source, AssetSource::PortScan);
        assert_eq!(node.sources[0].detail.as_deref(), Some("shodan"));
        assert_eq!(node.project_id.as_deref(), Some("p1"));
        assert_eq!(node.session_id.as_deref(), Some("s1"));
        assert_eq!(fake.calls().len(), 1);
    }

    #[tokio::test]
    async fn verify_tool_marks_closed_ports_and_respects_out_of_scope_confirmation() {
        let dir = TempDir::new("port-scan-tool-verify");
        let (pool, store) = pool_with_store(dir.path());
        seed_port(&store, "10.0.0.5", 80, "unverified", false, "p1", "s1");
        seed_port(&store, "10.0.0.5", 443, "unverified", false, "p1", "s1");
        seed_port(&store, "203.0.113.20", 8080, "unverified", false, "p1", "s1");
        let fake = ToolFakeNaabu::new("", "{\"ip\":\"10.0.0.5\",\"port\":443}\n");
        let tool = PortScanTool::with_pool(Arc::clone(&pool)).with_executor(fake.clone());
        let ctx = scoped_ctx(dir.path(), "p1", "s1", &["10.0.0.0/24"]);

        // Explicit targets: 203.0.113.20 is out of scope, so targets-omitted verify is tested below.
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "verify",
                    "targets": ["10.0.0.5"],
                    "ports": "80,443"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["verified"], 2);
        assert_eq!(v["open"], 1);
        assert_eq!(v["closed"], 1);
        let nodes = port_nodes(&store, "p1", "s1");
        assert_eq!(nodes.len(), 3);
        let closed = nodes.iter().find(|n| n.value == "10.0.0.5:80").unwrap();
        assert_eq!(closed.attributes["status"], "closed");
        assert_eq!(closed.attributes["verified"], true);
        assert!(closed.attributes["closed_at"].as_u64().unwrap_or(0) > 0);
        let open = nodes.iter().find(|n| n.value == "10.0.0.5:443").unwrap();
        assert_eq!(open.attributes["status"], "open");
        assert_eq!(open.attributes["verified"], true);

        // Targets omitted -> uses imported addresses; out-of-scope 203.0.113.20 is listed but not scanned.
        let calls_before = fake.calls().len();
        let res = tool
            .call(serde_json::json!({"mode": "verify"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["unverified"], 1);
        assert_eq!(v["unverified_addresses"], serde_json::json!(["203.0.113.20"]));
        let calls = fake.calls();
        assert_eq!(calls.len(), calls_before + 1);
        assert_eq!(calls.last().unwrap().1, vec!["10.0.0.5".to_string()]);

        // The model cannot enable out-of-scope scanning through the tool: even if it passes
        // verify_out_of_scope=true, the flag is ignored (fixed false) and no active scan is sent
        // for the out-of-scope address.
        fake.set_active(
            "{\"ip\":\"10.0.0.5\",\"port\":443}\n{\"ip\":\"203.0.113.20\",\"port\":8080}\n",
        );
        let calls_before = fake.calls().len();
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "verify",
                    "targets": ["203.0.113.20"],
                    "ports": "8080",
                    "verify_out_of_scope": true
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["unverified"], 1, "{v}");
        assert_eq!(v["unverified_addresses"], serde_json::json!(["203.0.113.20"]));
        assert_eq!(v["open"], 0, "{v}");
        assert_eq!(v["verified"], 0, "{v}");
        assert_eq!(fake.calls().len(), calls_before, "out-of-scope address must not be scanned");
        let nodes = port_nodes(&store, "p1", "s1");
        let confirmed = nodes.iter().find(|n| n.value == "203.0.113.20:8080").unwrap();
        assert_eq!(confirmed.attributes["status"], "unverified");
        assert_eq!(confirmed.attributes["verified"], false);
        assert!(confirmed.attributes.get("verified_out_of_scope").is_none());
    }

    #[tokio::test]
    async fn previous_out_of_scope_confirmation_does_not_authorize_new_requests() {
        let dir = TempDir::new("port-scan-tool-prev-confirm");
        let (pool, store) = pool_with_store(dir.path());
        // Seed an asset that records an earlier user-confirmed out-of-scope scan.
        let attrs = serde_json::json!({
            "ip": "203.0.113.30",
            "port": 443,
            "status": "open",
            "verified": true,
            "in_scope": false,
            "verified_out_of_scope": true
        });
        let draft = AssetDraft::new(
            AssetKind::PortService,
            "203.0.113.30:443",
            AssetSourceRecord::new(AssetSource::PortScan, Some("naabu"), "previous confirmation"),
        )
        .with_attributes(attrs.as_object().cloned().unwrap_or_default())
        .with_owner(Some("p1".to_string()), Some("s1".to_string()));
        store.upsert(draft).unwrap();

        let fake = ToolFakeNaabu::new("", "{\"ip\":\"203.0.113.30\",\"port\":443}\n");
        let tool = PortScanTool::with_pool(Arc::clone(&pool)).with_executor(fake.clone());
        let ctx = scoped_ctx(dir.path(), "p1", "s1", &["10.0.0.0/24"]);
        // Every new run still requires fresh confirmation; the tool cannot scan it.
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "verify",
                    "targets": ["203.0.113.30"],
                    "ports": "443",
                    "verify_out_of_scope": true
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["unverified"], 1, "{v}");
        assert_eq!(v["open"], 0, "{v}");
        assert!(fake.calls().is_empty(), "previous confirmation must not auto-authorize");
        let nodes = port_nodes(&store, "p1", "s1");
        let node = nodes.iter().find(|n| n.value == "203.0.113.30:443").unwrap();
        assert_eq!(node.attributes["status"], "open", "existing attributes must not be silently rewritten as newly verified");
        assert_eq!(node.attributes["verified_out_of_scope"], true);
    }

    #[tokio::test]
    async fn ownership_cannot_be_widened_and_no_scan_happens() {
        let dir = TempDir::new("port-scan-tool-owner");
        let (pool, store) = pool_with_store(dir.path());
        let fake = ToolFakeNaabu::new("{\"ip\":\"10.0.0.5\",\"port\":443}\n", "");
        let tool = PortScanTool::with_pool(Arc::clone(&pool)).with_executor(fake.clone());
        let ctx = ctx_for(dir.path(), Some("p1"), Some("s1"));

        let res = tool
            .call(
                serde_json::json!({
                    "mode": "import",
                    "targets": ["10.0.0.5"],
                    "project_id": "p2"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("outside the caller's project scope"), "{}", res.content);
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "import",
                    "targets": ["10.0.0.5"],
                    "session_id": "s2"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("outside the caller's session scope"), "{}", res.content);
        assert!(fake.calls().is_empty());
        assert!(store.is_empty());

        let res = tool
            .call(
                serde_json::json!({
                    "mode": "import",
                    "targets": ["10.0.0.5"],
                    "project_id": "p1",
                    "session_id": "s1"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert_eq!(fake.calls().len(), 1);
        assert_eq!(port_nodes(&store, "p1", "s1").len(), 1);
    }

    #[tokio::test]
    async fn missing_naabu_returns_install_hint_without_writing_assets() {
        let dir = TempDir::new("port-scan-tool-missing");
        let (pool, store) = pool_with_store(dir.path());
        let tool = PortScanTool::with_pool(pool).with_executor(Arc::new(
            crate::assets::port_scan::SystemNaabu::with_binary(dir.path().join("no-naabu")),
        ));
        let ctx = ctx_for(dir.path(), Some("p1"), Some("s1"));
        let res = tool
            .call(
                serde_json::json!({"mode": "import", "targets": ["10.0.0.5"]}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("naabu"), "{}", res.content);
        assert!(res.content.contains("安装"), "{}", res.content);
        assert!(res.content.contains("go install"), "{}", res.content);
        assert!(res.content.contains("不会自动下载安装"), "{}", res.content);
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn long_lists_are_truncated_with_asset_query_hint() {
        let dir = TempDir::new("port-scan-tool-truncate");
        let (pool, _store) = pool_with_store(dir.path());
        let mut passive = String::new();
        let mut targets: Vec<String> = Vec::new();
        for i in 1..=60u16 {
            let ip = format!("203.0.113.{i}");
            passive.push_str(&format!("{{\"ip\":\"{ip}\",\"port\":80}}\n"));
            targets.push(ip);
        }
        let fake = ToolFakeNaabu::new(&passive, "");
        let tool = PortScanTool::with_pool(pool).with_executor(fake);
        let ctx = scoped_ctx(dir.path(), "p1", "s1", &["10.0.0.0/24"]);
        let res = tool
            .call(
                serde_json::json!({"mode": "import", "targets": targets, "max_hosts": 100}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let v: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(v["imported"], 60);
        assert_eq!(v["unverified"], 60);
        assert_eq!(v["unverified_addresses"].as_array().unwrap().len(), 50);
        assert_eq!(v["truncated"], true);
        assert!(v["hint"].as_str().unwrap_or("").contains("asset_query"), "{v}");
    }

    #[tokio::test]
    async fn explicit_project_loads_project_scope_when_caller_unscoped() {
        let _home =
            crate::config::test_support::IsolatedOxsyHome::new("port-scan-tool-explicit-scope")
                .await;
        let dir = TempDir::new("port-scan-tool-explicit-scope");
        let session_dir = crate::session::default_session_dir();
        let project = crate::projects::ProjectStore::open(&session_dir)
            .create(&crate::projects::ProjectInput {
                name: "Scoped Port Scan Project".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: Some(ScopePolicy {
                    cidrs: vec!["10.0.0.0/24".into()],
                    ..Default::default()
                }),
            })
            .unwrap();
        let (pool, _store) = pool_with_store(dir.path());
        let fake = ToolFakeNaabu::new("", "");
        let tool = PortScanTool::with_pool(pool).with_executor(fake.clone());
        // Caller has no project/session ownership; explicit project_id must still load its scope.
        let ctx = ctx_for(dir.path(), None, None);
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "verify",
                    "targets": ["203.0.113.9"],
                    "ports": "80",
                    "project_id": project.id
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let out: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(
            out["unverified"], 1,
            "out-of-scope target must be skipped with the explicit project's scope: {out}"
        );
        assert!(
            fake.calls().is_empty(),
            "out-of-scope target must not be scanned: {:?}",
            fake.calls()
        );

        // An in-scope target under the same explicit project is scanned.
        let res = tool
            .call(
                serde_json::json!({
                    "mode": "verify",
                    "targets": ["10.0.0.5"],
                    "ports": "80",
                    "project_id": project.id
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let calls = fake.calls();
        assert!(
            calls.iter().any(|(kind, hosts, _)| {
                *kind == NaabuScanKind::Active && hosts.contains(&"10.0.0.5".to_string())
            }),
            "in-scope target must be scanned: {calls:?}"
        );
    }
}
