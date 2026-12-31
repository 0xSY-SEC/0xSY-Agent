//! 内置工具 `company_query`：查询风鸟企业信息（12 个接口）。
//!
//! 本文件只实现工具本身；注册（追加到 `src/tools/builtin.rs` 末尾、更新 `README.md` 与单测）
//! 由核心部分的同事完成。
//!
//! - 凭证只从环境变量 `FN_API_KEY` 读取（见 [`super::company`]），工具入参不接受 Key；
//! - 输出不包含凭证与完整请求 URL；
//! - 显式传入的 `project_id` / `session_id` 与调用者不一致时直接返回错误（参照 `site_map`）；
//! - 查询结果转换为企业节点与人员节点（`asset_nodes`），供资产数据层写入。

use super::ce_sources::CeQueryContext;
use super::company::{
    CompanyClient, CompanyDimension, CompanyError, CompanySearchHit, dimension_to_asset_nodes,
    search_hits_to_asset_nodes, write_company_asset_nodes,
};
use crate::assets::AssetStore;
use crate::browser::policy::BrowserPolicyConfig;
use crate::browser::BrowserPool;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::{Arc, OnceLock};

/// 工具名称。
pub const COMPANY_QUERY_TOOL_NAME: &str = "company_query";

const MAX_RESULT_CHARS: usize = 24_000;
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 100;

const DESCRIPTION: &str = "查询风鸟企业信息：action='search' 按中文企业简称/全称搜索并获取 entid；其余 action 按 entid 查询企业基本信息、股东、高管、对外投资、工商变更、被执行人、失信被执行人、限制高消费、经营异常、严重违法、行政处罚共 11 个数据维度。凭证从环境变量 FN_API_KEY 读取（未配置时返回提示，不发出请求）。返回结果附带转换为企业节点/人员节点的 asset_nodes；额度用完会停止查询并提示用户确认。";

const DIMENSION_ACTIONS: &[&str] = &[
    "basic_info",
    "shareholders",
    "executives",
    "investments",
    "changes",
    "executed",
    "dishonest",
    "limit_consumption",
    "abnormal_operation",
    "serious_illegal",
    "administrative_penalty",
];

fn action_list() -> Vec<&'static str> {
    let mut actions = vec!["search"];
    actions.extend_from_slice(DIMENSION_ACTIONS);
    actions
}

/// `company_query` 工具。
pub struct CompanyQueryTool {
    client: Option<Arc<CompanyClient>>,
    lazy_client: OnceLock<Arc<CompanyClient>>,
    policy: Option<BrowserPolicyConfig>,
    assets_store: Option<Arc<AssetStore>>,
}

impl Default for CompanyQueryTool {
    fn default() -> Self {
        Self::new()
    }
}

impl CompanyQueryTool {
    /// 生产构造函数：首次调用时从环境变量读取 `FN_API_KEY` 与基地址。
    pub fn new() -> Self {
        Self {
            client: None,
            lazy_client: OnceLock::new(),
            policy: None,
            assets_store: None,
        }
    }

    /// 使用外部注入的客户端创建工具（测试或嵌入使用）。
    pub fn with_client(client: Arc<CompanyClient>) -> Self {
        Self {
            client: Some(client),
            lazy_client: OnceLock::new(),
            policy: None,
            assets_store: None,
        }
    }

    /// 指定出网 URL/SSRF 策略（测试使用；默认从浏览器池配置读取）。
    pub fn with_policy(mut self, policy: BrowserPolicyConfig) -> Self {
        self.policy = Some(policy);
        self
    }

    /// 指定资产存储（测试使用；默认写入浏览器池绑定的资产数据层）。
    pub fn with_assets_store(mut self, store: Arc<AssetStore>) -> Self {
        self.assets_store = Some(store);
        self
    }

    /// Resolve the shared browser pool when the policy or asset store was not injected
    /// (production path). Web tool calls require the shared pool bound to the session/project
    /// and return an error when unbound; CLI/standalone calls keep the fallback pool.
    fn resolve_pool(&self, ctx: &ToolContext) -> Result<Option<Arc<BrowserPool>>, String> {
        if self.policy.is_some() && self.assets_store.is_some() {
            return Ok(None);
        }
        super::tool::resolve_shared_pool(None, ctx, COMPANY_QUERY_TOOL_NAME).map(Some)
    }

    fn assets_store(
        &self,
        pool: Option<&Arc<BrowserPool>>,
    ) -> Result<Arc<AssetStore>, String> {
        if let Some(store) = &self.assets_store {
            return Ok(Arc::clone(store));
        }
        pool.map(|pool| pool.assets_store()).ok_or_else(|| {
            format!("{COMPANY_QUERY_TOOL_NAME}: browser pool is not available")
        })
    }

    fn client(&self) -> Arc<CompanyClient> {
        if let Some(client) = &self.client {
            return Arc::clone(client);
        }
        Arc::clone(self.lazy_client.get_or_init(|| Arc::new(CompanyClient::from_env())))
    }

    fn policy(&self, pool: Option<&Arc<BrowserPool>>) -> Result<BrowserPolicyConfig, String> {
        if let Some(policy) = &self.policy {
            return Ok(policy.clone());
        }
        pool.map(|pool| pool.policy_config()).ok_or_else(|| {
            format!("{COMPANY_QUERY_TOOL_NAME}: browser pool is not available")
        })
    }
}

fn non_empty_str<'a>(input: &'a Value, key: &str) -> Option<&'a str> {
    input
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn check_input(input: &Value) -> Result<(), String> {
    if !input.is_object() {
        return Err("company_query: input must be a JSON object".to_string());
    }
    let Some(action) = input.get("action").and_then(Value::as_str) else {
        return Err("company_query: `action` is required and must be a string".to_string());
    };
    let valid_actions = action_list();
    if !valid_actions.contains(&action) {
        return Err(format!(
            "company_query: invalid action `{action}` (expected one of {})",
            valid_actions.join(", ")
        ));
    }
    for key in ["keyword", "entid", "project_id", "session_id"] {
        if let Some(value) = input.get(key).filter(|v| !v.is_null())
            && !value.is_string()
        {
            return Err(format!("company_query: `{key}` must be a string"));
        }
    }
    if let Some(limit) = input.get("limit").filter(|v| !v.is_null())
        && limit.as_u64().is_none_or(|n| n == 0 || n > MAX_LIMIT as u64)
    {
        return Err(format!(
            "company_query: `limit` must be an integer between 1 and {MAX_LIMIT}"
        ));
    }
    if action == "search" {
        if non_empty_str(input, "keyword").is_none() {
            return Err("company_query: action `search` requires a non-empty Chinese `keyword`".to_string());
        }
    } else if non_empty_str(input, "entid").is_none() {
        return Err(format!(
            "company_query: action `{action}` requires a non-empty `entid` (from `search` results)"
        ));
    }
    Ok(())
}

/// 解析并校验调用者的项目/会话归属：显式入参不能放宽调用者归属（与 `site_map` 一致）。
fn resolve_owner(input: &Value, ctx: &ToolContext) -> Result<(Option<String>, Option<String>), String> {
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
    let explicit_project = non_empty_str(input, "project_id").map(str::to_string);
    let explicit_session = non_empty_str(input, "session_id").map(str::to_string);
    if let (Some(caller), Some(explicit)) = (caller_project.as_deref(), explicit_project.as_deref())
        && caller != explicit
    {
        return Err(format!(
            "company_query: project_id `{explicit}` is outside the caller's project scope (caller project `{caller}`)"
        ));
    }
    if let (Some(caller), Some(explicit)) = (caller_session.as_deref(), explicit_session.as_deref())
        && caller != explicit
    {
        return Err(format!(
            "company_query: session_id `{explicit}` is outside the caller's session scope (caller session `{caller}`)"
        ));
    }
    Ok((
        caller_project.or(explicit_project),
        caller_session.or(explicit_session),
    ))
}

fn error_message(err: &CompanyError) -> String {
    let prefix = if err.needs_user_confirmation() {
        "company_query: 达到单次任务查询上限，需要用户确认后才能继续；"
    } else if matches!(err, CompanyError::QuotaExhausted { .. }) {
        "company_query: 风鸟额度已用完，已停止任务；"
    } else {
        "company_query: "
    };
    format!("{prefix}{err}")
}

fn bounded(mut value: Value, array_key: &str, max_chars: usize) -> String {
    loop {
        let text = serde_json::to_string(&value).unwrap_or_else(|_| "{\"ok\":true}".to_string());
        if text.chars().count() <= max_chars {
            return text;
        }
        let len = value
            .get(array_key)
            .and_then(Value::as_array)
            .map(|arr| arr.len())
            .unwrap_or(0);
        if len == 0 {
            return text;
        }
        let new_len = len / 2;
        if let Some(arr) = value.get_mut(array_key).and_then(Value::as_array_mut) {
            arr.truncate(new_len);
        }
        value["truncated"] = json!(true);
        value["returned"] = json!(new_len);
    }
}

#[async_trait]
impl Tool for CompanyQueryTool {
    fn name(&self) -> &str {
        COMPANY_QUERY_TOOL_NAME
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        let mut actions = vec!["search"];
        actions.extend_from_slice(DIMENSION_ACTIONS);
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": actions,
                    "description": "search 搜索企业获取 entid；其余动作按 entid 查询对应数据维度。"
                },
                "keyword": {
                    "type": "string",
                    "description": "企业搜索关键词，必须是中文（企业简称或全称），action=search 时必填。"
                },
                "entid": {
                    "type": "string",
                    "description": "企业唯一标识，来自 search 结果，维度查询动作必填。"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_LIMIT,
                    "default": DEFAULT_LIMIT,
                    "description": "返回记录数上限（默认 50）。"
                },
                "project_id": {
                    "type": "string",
                    "description": "可选项目归属过滤，必须与调用者项目一致，不能放宽调用者归属。"
                },
                "session_id": {
                    "type": "string",
                    "description": "可选会话归属过滤，必须与调用者会话一致，不能放宽调用者归属。"
                }
            },
            "required": ["action"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        // 会把企业节点与人员节点写入资产数据层，因此不是只读工具。
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        // 外部接口有查询额度限制，按顺序执行便于预算控制与停止。
        false
    }

    fn should_defer(&self) -> bool {
        false
    }

    fn validate_input(&self, input: &Value, _ctx: &ToolContext) -> Result<(), String> {
        check_input(input)
    }

    async fn call(&self, input: Value, ctx: &ToolContext) -> Result<ToolResult, ToolError> {
        if let Err(msg) = check_input(&input) {
            return Ok(ToolResult::error(msg));
        }
        let (project_id, session_id) = match resolve_owner(&input, ctx) {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let action = input
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let base_client = self.client();
        if !base_client.is_configured() {
            return Ok(ToolResult::error(error_message(&CompanyError::NotConfigured)));
        }
        // 每次工具调用单独计数（上限 50），不延续上一次调用的计数。
        let client = base_client.fresh_budget();
        let pool = match self.resolve_pool(ctx) {
            Ok(pool) => pool,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let policy = match self.policy(pool.as_ref()) {
            Ok(policy) => policy,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        // Load the resolved project/session authorization scope (explicit project_id/session_id
        // included) when the caller itself has no project attribution; intersect with ctx.scope().
        let scope = super::tool::domain_collect_scope(
            ctx,
            project_id.as_deref(),
            session_id.as_deref(),
        );
        let query_ctx = CeQueryContext::new(&policy, scope.as_deref());
        let store = match self.assets_store(pool.as_ref()) {
            Ok(store) => store,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let limit = input
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_LIMIT)
            .clamp(1, MAX_LIMIT);
        let max_chars = if ctx.max_result_size_chars == 0 {
            MAX_RESULT_CHARS
        } else {
            ctx.max_result_size_chars.min(MAX_RESULT_CHARS)
        };

        if action == "search" {
            let keyword = non_empty_str(&input, "keyword").unwrap_or("");
            return match client.search_hint(&query_ctx, keyword).await {
                Ok(hits) => {
                    let shown: Vec<CompanySearchHit> = hits.iter().take(limit).cloned().collect();
                    let asset_nodes = search_hits_to_asset_nodes(&shown);
                    let assets_written = write_company_asset_nodes(
                        &store,
                        &asset_nodes,
                        project_id.as_deref(),
                        session_id.as_deref(),
                    );
                    let value = json!({
                        "ok": true,
                        "action": "search",
                        "keyword": keyword.trim(),
                        "total": hits.len(),
                        "returned": shown.len(),
                        "truncated": hits.len() > shown.len(),
                        "hits": shown,
                        "asset_nodes": asset_nodes,
                        "assets_written": assets_written,
                    });
                    Ok(ToolResult::ok(bounded(value, "hits", max_chars)))
                }
                Err(err) => Ok(ToolResult::error(error_message(&err))),
            };
        }

        let Some(dimension) = CompanyDimension::from_id(&action) else {
            return Ok(ToolResult::error(format!(
                "company_query: unknown action `{action}`"
            )));
        };
        let entid = non_empty_str(&input, "entid").unwrap_or("").to_string();
        match client.fetch_dimension(&query_ctx, &entid, dimension).await {
            Ok(data) => {
                let shown: Vec<Value> = data.records.iter().take(limit).cloned().collect();
                let asset_nodes = dimension_to_asset_nodes(&entid, None, dimension, &data);
                let assets_written = write_company_asset_nodes(
                    &store,
                    &asset_nodes,
                    project_id.as_deref(),
                    session_id.as_deref(),
                );
                let value = json!({
                    "ok": true,
                    "action": action,
                    "label": dimension.label(),
                    "version": dimension.version(),
                    "entid": entid,
                    "no_records": data.no_records || data.records.is_empty(),
                    "total": data.records.len(),
                    "returned": shown.len(),
                    "truncated": data.records.len() > shown.len(),
                    "records": shown,
                    "asset_nodes": asset_nodes,
                    "assets_written": assets_written,
                });
                Ok(ToolResult::ok(bounded(value, "records", max_chars)))
            }
            Err(err) => Ok(ToolResult::error(error_message(&err))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::ce_sources::test_support::{local_policy, start_mock, MockReply};
    use crate::assets::company::{CompanyQueryBudget, FENGNIAO_DEFAULT_BASE_URL};

    const TEST_KEY: &str = "TEST_FN_TOOL_KEY_PLACEHOLDER";

    fn test_ctx(dir: &TempDir) -> ToolContext {
        ToolContext {
            cwd: dir.path().to_path_buf(),
            bash_timeout_ms: 1_000,
            max_result_size_chars: 30_000,
            tool_output_dir: dir.path().join("tool-output"),
            parent_agent: None,
            parent_tool_use_id: None,
            subagent_event_tx: None,
            skills: None,
            tasks: None,
            tools: None,
            session_id: Some("session-1".to_string()),
            project_id: Some("project-1".to_string()),
            caller_id: Some("main".to_string()),
            traffic: None,
        }
    }

    fn tool_for(base: &str, key: Option<&str>) -> (CompanyQueryTool, Arc<AssetStore>) {
        let client = CompanyClient::new(
            format!("{base}/prod-qbb-api"),
            key.map(str::to_string),
        );
        let store = Arc::new(AssetStore::new(crate::assets::AssetStoreConfig::default()));
        let tool = CompanyQueryTool::with_client(Arc::new(client))
            .with_policy(local_policy())
            .with_assets_store(Arc::clone(&store));
        (tool, store)
    }

    #[test]
    fn schema_and_input_validation() {
        let tool = CompanyQueryTool::new();
        assert_eq!(tool.name(), "company_query");
        assert!(!tool.description().is_empty());
        let schema = tool.input_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["required"], json!(["action"]));
        let actions = schema["properties"]["action"]["enum"].as_array().unwrap();
        assert_eq!(actions.len(), 12);
        assert!(actions.contains(&json!("search")));
        assert!(actions.contains(&json!("shareholders")));
        assert!(actions.contains(&json!("administrative_penalty")));
        assert!(!format!("{schema}").contains("FN_API_KEY\""));
        assert!(!tool.is_read_only(&json!({"action": "search"})));
        assert!(!tool.is_concurrency_safe(&json!({"action": "search"})));
        assert!(!tool.should_defer());

        let dir = TempDir::new("company-tool-validate");
        let ctx = test_ctx(&dir);
        assert!(tool.validate_input(&json!({}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "nope"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "search"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "search", "keyword": "  "}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "shareholders"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "shareholders", "entid": 123}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "shareholders", "entid": "E1", "limit": 0}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "shareholders", "entid": "E1", "limit": 101}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"action": "search", "keyword": "测试"}), &ctx).is_ok());
        assert!(tool.validate_input(&json!({"action": "shareholders", "entid": "E1"}), &ctx).is_ok());
        let _ = FENGNIAO_DEFAULT_BASE_URL;
    }

    #[tokio::test]
    async fn search_action_returns_hits_and_asset_nodes_without_secret() {
        let mock = start_mock(|req| {
            assert_eq!(req.path, "/prod-qbb-api/skills/searchHint");
            assert_eq!(req.query_value("key"), Some("测试"));
            assert_eq!(req.query_value("apikey"), Some(TEST_KEY));
            MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"ENTID001","name":"测试科技有限公司","creditCode":"91310000TEST","legalPerson":"张三","status":"存续"}]}"#,
            )
        })
        .await;
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("company-tool-search");
        let ctx = test_ctx(&dir);
        let result = tool
            .call(json!({"action": "search", "keyword": "测试"}), &ctx)
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(!result.content.contains(TEST_KEY));
        let value: Value = serde_json::from_str(&result.content).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["total"], 1);
        assert_eq!(value["hits"][0]["entid"], "ENTID001");
        let nodes = value["asset_nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0]["kind"], "enterprise");
        assert_eq!(nodes[1]["kind"], "person");
        assert_eq!(value["assets_written"], 2);
        assert_eq!(mock.request_count(), 1);
        // 资产节点写入资产数据层，归属调用者项目/会话，来源为 company_info。
        assert_eq!(store.len(), 2);
        let (stored, total) = store.list(&crate::assets::AssetFilter {
            project_id: Some("project-1".to_string()),
            session_id: Some("session-1".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 2);
        assert!(stored.iter().any(|n| n.kind == crate::assets::AssetKind::Company && n.value == "ENTID001"));
        assert!(stored.iter().any(|n| n.kind == crate::assets::AssetKind::Person && n.value == "张三"));
        assert!(stored.iter().all(|n| n.sources.iter().any(|s| s.source == crate::assets::AssetSource::CompanyInfo)));
    }

    #[tokio::test]
    async fn dimension_action_returns_records_and_nodes() {
        let mock = start_mock(|req| {
            assert_eq!(req.path, "/prod-qbb-api/skills/dataDimension");
            assert_eq!(req.query_value("version"), Some("B2"));
            assert_eq!(req.query_value("entid"), Some("ENTID001"));
            MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":{"list":[{"shareholderName":"张三","shareholderType":"自然人股东","shareRatio":"60%"},{"shareholderName":"某某投资有限公司","shareholderType":"企业法人","shareRatio":"40%","creditCode":"91310000INV"}]}}"#,
            )
        })
        .await;
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("company-tool-dimension");
        let ctx = test_ctx(&dir);
        let result = tool
            .call(
                json!({"action": "shareholders", "entid": "ENTID001"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert!(!result.content.contains(TEST_KEY));
        let value: Value = serde_json::from_str(&result.content).unwrap();
        assert_eq!(value["version"], "B2");
        assert_eq!(value["total"], 2);
        let nodes = value["asset_nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0]["kind"], "person");
        assert_eq!(nodes[1]["kind"], "enterprise");
        assert_eq!(value["assets_written"], 2);
        assert_eq!(store.len(), 2);
    }

    #[tokio::test]
    async fn quota_exhausted_reports_stop_and_hides_secret() {
        let mock = start_mock(|_| {
            MockReply::json(format!(
                r#"{{"code":9999,"msg":"今日额度已用完 {TEST_KEY}","data":null,"success":false}}"#
            ))
        })
        .await;
        let (tool, _store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("company-tool-quota");
        let ctx = test_ctx(&dir);
        let result = tool
            .call(json!({"action": "basic_info", "entid": "ENTID001"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("额度"), "{}", result.content);
        assert!(result.content.contains("停止"), "{}", result.content);
        assert!(!result.content.contains(TEST_KEY), "{}", result.content);
    }

    #[tokio::test]
    async fn not_configured_returns_clear_message_without_request() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[]}"#)).await;
        let (tool, _store) = tool_for(&mock.base, None);
        let dir = TempDir::new("company-tool-unconfigured");
        let ctx = test_ctx(&dir);
        let result = tool
            .call(json!({"action": "search", "keyword": "测试"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("FN_API_KEY"), "{}", result.content);
        assert!(result.content.contains("未配置"), "{}", result.content);
        assert_eq!(mock.request_count(), 0);
    }

    #[tokio::test]
    async fn ownership_cannot_be_widened_by_input() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[{"name":"x"}],"success":true}"#)).await;
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("company-tool-ownership");
        let ctx = test_ctx(&dir);

        let result = tool
            .call(
                json!({"action": "basic_info", "entid": "ENTID001", "project_id": "other-project"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("outside the caller's project scope"));
        assert_eq!(mock.request_count(), 0);

        let result = tool
            .call(
                json!({"action": "basic_info", "entid": "ENTID001", "session_id": "other-session"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("outside the caller's session scope"));
        assert_eq!(mock.request_count(), 0);

        let result = tool
            .call(
                json!({
                    "action": "basic_info",
                    "entid": "ENTID001",
                    "project_id": "project-1",
                    "session_id": "session-1"
                }),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!result.is_error, "{}", result.content);
        assert_eq!(mock.request_count(), 1);
        assert_eq!(store.len(), 1);
        let (owned, total) = store.list(&crate::assets::AssetFilter {
            project_id: Some("project-1".to_string()),
            session_id: Some("session-1".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(owned[0].project_id.as_deref(), Some("project-1"));
        assert_eq!(owned[0].session_id.as_deref(), Some("session-1"));
    }

    #[tokio::test]
    async fn tool_budget_is_per_call_and_exhaustion_requires_confirmation() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[],"success":true}"#)).await;
        // 预算上限 1 只作用于单次工具调用：两次独立调用各自从 0 开始计数，都应成功。
        let client = CompanyClient::new(format!("{}/prod-qbb-api", mock.base), Some(TEST_KEY.to_string()))
            .with_budget(Arc::new(CompanyQueryBudget::new(1)));
        let store = Arc::new(AssetStore::new(crate::assets::AssetStoreConfig::default()));
        let tool = CompanyQueryTool::with_client(Arc::new(client))
            .with_policy(local_policy())
            .with_assets_store(Arc::clone(&store));
        let dir = TempDir::new("company-tool-budget");
        let ctx = test_ctx(&dir);
        let first = tool
            .call(json!({"action": "basic_info", "entid": "ENTID001"}), &ctx)
            .await
            .unwrap();
        assert!(!first.is_error, "{}", first.content);
        let second = tool
            .call(json!({"action": "shareholders", "entid": "ENTID001"}), &ctx)
            .await
            .unwrap();
        assert!(!second.is_error, "second call must get a fresh budget: {}", second.content);
        assert_eq!(mock.request_count(), 2);

        // 单次调用内预算为 0 时立即返回需要用户确认的错误，不发请求。
        let zero_client =
            CompanyClient::new(format!("{}/prod-qbb-api", mock.base), Some(TEST_KEY.to_string()))
                .with_budget(Arc::new(CompanyQueryBudget::new(0)));
        let zero_tool = CompanyQueryTool::with_client(Arc::new(zero_client))
            .with_policy(local_policy())
            .with_assets_store(store);
        let exhausted = zero_tool
            .call(json!({"action": "basic_info", "entid": "ENTID001"}), &ctx)
            .await
            .unwrap();
        assert!(exhausted.is_error);
        assert!(exhausted.content.contains("用户确认"), "{}", exhausted.content);
        assert_eq!(mock.request_count(), 2, "exhausted budget must not send a request");
    }

    #[tokio::test]
    async fn invalid_keyword_is_reported_as_tool_error() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[]}"#)).await;
        let (tool, _store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("company-tool-invalid");
        let ctx = test_ctx(&dir);
        let result = tool
            .call(json!({"action": "search", "keyword": "Tencent"}), &ctx)
            .await
            .unwrap();
        assert!(result.is_error);
        assert!(result.content.contains("中文"), "{}", result.content);
        assert_eq!(mock.request_count(), 0);
    }

    #[tokio::test]
    async fn explicit_project_scope_is_loaded_for_unscoped_caller() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new(
            "company-tool-explicit-scope",
        )
        .await;
        let dir = TempDir::new("company-tool-explicit-scope");
        let session_dir = crate::session::default_session_dir();
        let project = crate::projects::ProjectStore::open(&session_dir)
            .create(&crate::projects::ProjectInput {
                name: "Scoped Company Project".into(),
                description: None,
                color: None,
                cwd: Some(dir.path().to_string_lossy().into_owned()),
                scope: Some(crate::scope::ScopePolicy {
                    cidrs: vec!["10.0.0.0/24".into()],
                    ..Default::default()
                }),
            })
            .unwrap();
        let mock = start_mock(|_| {
            MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"ENTID001","name":"测试科技有限公司"}]}"#,
            )
        })
        .await;
        let (tool, _store) = tool_for(&mock.base, Some(TEST_KEY));
        // Caller has no project/session attribution; explicit project_id must load its scope.
        let ctx = ToolContext {
            project_id: None,
            session_id: None,
            ..test_ctx(&dir)
        };
        let result = tool
            .call(
                json!({"action": "basic_info", "entid": "ENTID001", "project_id": project.id}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(result.is_error, "{}", result.content);
        assert!(
            result.content.contains("out of scope"),
            "expected project scope rejection: {}",
            result.content
        );
        assert_eq!(
            mock.request_count(),
            0,
            "out-of-scope API host must not receive any request"
        );
    }

}
