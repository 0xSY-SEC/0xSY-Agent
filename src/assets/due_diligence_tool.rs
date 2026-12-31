//! Built-in tool `due_diligence`: one-click company due diligence report.
//!
//! - Input: `company` (required, Chinese company name), `entid` (optional, an enterprise id the
//!   user selected from a previous candidate list), `max_queries` (optional, 1..=100, default
//!   50), `project_id` / `session_id` (cannot widen the caller's ownership).
//! - Multiple search candidates are returned as `status: "needs_selection"` with the candidate
//!   list; the tool never guesses an enterprise.
//! - Credentials are read from `FN_API_KEY` only (via [`CompanyClient::from_env`]); results never
//!   include the key or full request URLs.

use super::ce_sources::CeQueryContext;
use super::company::{CompanyClient, CompanyError};
use super::due_diligence::{
    DEFAULT_DUE_DILIGENCE_MAX_QUERIES, DUE_DILIGENCE_TOOL_NAME, DueDiligenceOutcome,
    MAX_DUE_DILIGENCE_QUERIES, run_due_diligence,
};
use super::tool::resolve_owner;
use super::{AssetKind, AssetStore};
use crate::browser::policy::BrowserPolicyConfig;
use crate::browser::BrowserPool;
use crate::tools::contract::{Tool, ToolContext, ToolError, ToolResult};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::{Arc, OnceLock};

const MAX_RESULT_CHARS: usize = 24_000;

const DESCRIPTION: &str = "一键尽调：输入中文企业名称，先通过风鸟企业搜索确认企业主体（多个候选时返回候选列表，不自行猜测；用户选定后通过 entid 重试），随后依次查询企业基本信息、股东、高管、对外投资、工商变更、经营异常、行政处罚、被执行人、失信被执行人、限制高消费、严重违法共 11 个维度。单个维度失败不影响其他维度；查询总数默认上限 50 次（可配置，最大 100），用完即停止并生成部分报告。风险评级分为低风险、需要关注、高风险，报告列出评级规则与依据（各风险维度记录数与严重程度），保存为资产数据层中的 due_diligence_report 节点并生成 Markdown。凭证只从环境变量 FN_API_KEY 读取；调用者 project_id/session_id 归属不可放宽。";

pub struct DueDiligenceTool {
    client: Option<Arc<CompanyClient>>,
    lazy_client: OnceLock<Arc<CompanyClient>>,
    policy: Option<BrowserPolicyConfig>,
    assets_store: Option<Arc<AssetStore>>,
}

impl Default for DueDiligenceTool {
    fn default() -> Self {
        Self::new()
    }
}

impl DueDiligenceTool {
    /// Production constructor: lazily reads `FN_API_KEY` and the Fengniao base URL from env.
    pub fn new() -> Self {
        Self {
            client: None,
            lazy_client: OnceLock::new(),
            policy: None,
            assets_store: None,
        }
    }

    /// Inject a client (tests / embedding).
    pub fn with_client(client: Arc<CompanyClient>) -> Self {
        Self {
            client: Some(client),
            lazy_client: OnceLock::new(),
            policy: None,
            assets_store: None,
        }
    }

    /// Override the URL/SSRF policy (tests); default reads the browser pool policy.
    pub fn with_policy(mut self, policy: BrowserPolicyConfig) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Override the asset store (tests); default uses the browser pool's asset store.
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
        super::tool::resolve_shared_pool(None, ctx, DUE_DILIGENCE_TOOL_NAME).map(Some)
    }

    fn assets_store(
        &self,
        pool: Option<&Arc<BrowserPool>>,
    ) -> Result<Arc<AssetStore>, String> {
        if let Some(store) = &self.assets_store {
            return Ok(Arc::clone(store));
        }
        pool.map(|pool| pool.assets_store()).ok_or_else(|| {
            format!("{DUE_DILIGENCE_TOOL_NAME}: browser pool is not available")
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
            format!("{DUE_DILIGENCE_TOOL_NAME}: browser pool is not available")
        })
    }
}

struct DueDiligenceInput {
    company: String,
    entid: Option<String>,
    max_queries: usize,
}

fn parse_input(input: &Value) -> Result<DueDiligenceInput, String> {
    let Some(obj) = input.as_object() else {
        return Err("input must be a JSON object".to_string());
    };
    let company = obj
        .get("company")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "`company` is required and must be a non-empty Chinese company name".to_string())?;
    if company.chars().count() > 100 {
        return Err("`company` supports at most 100 characters".to_string());
    }
    if company.chars().any(|c| c.is_control()) {
        return Err("`company` contains control characters".to_string());
    }
    let entid = match obj.get("entid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > 128
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err("`entid` is invalid (use the entid returned by the company search)".to_string());
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(_) => return Err("`entid` must be a string".to_string()),
    };
    let max_queries = match obj.get("max_queries") {
        None | Some(Value::Null) => DEFAULT_DUE_DILIGENCE_MAX_QUERIES,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                format!("`max_queries` must be an integer between 1 and {MAX_DUE_DILIGENCE_QUERIES}")
            })?;
            if n == 0 || n as usize > MAX_DUE_DILIGENCE_QUERIES {
                return Err(format!(
                    "`max_queries` must be an integer between 1 and {MAX_DUE_DILIGENCE_QUERIES}"
                ));
            }
            n as usize
        }
    };
    for key in ["project_id", "session_id"] {
        if let Some(value) = obj.get(key).filter(|v| !v.is_null())
            && !value.is_string()
        {
            return Err(format!("`{key}` must be a string"));
        }
    }
    Ok(DueDiligenceInput {
        company: company.to_string(),
        entid,
        max_queries,
    })
}

/// Shrink an oversized tool result while keeping valid JSON: first drop the Markdown copy, then
/// halve the largest report lists, and as a last resort drop the nested report body (the full
/// report is always persisted in the asset store and addressable by `report_id`).
fn fit_tool_result(mut value: Value, max_chars: usize) -> String {
    loop {
        let text = serde_json::to_string(&value).unwrap_or_else(|_| "{\"ok\":true}".to_string());
        if text.chars().count() <= max_chars {
            return text;
        }
        if let Some(obj) = value.as_object_mut() {
            if obj.remove("markdown").is_some() {
                obj.insert("markdown_truncated".to_string(), json!(true));
                obj.insert(
                    "markdown_hint".to_string(),
                    json!("完整 Markdown 已随报告保存，可通过 GET /api/assets/due-diligence/{report_id}/export 导出"),
                );
                continue;
            }
            if let Some(report) = obj.get_mut("report").and_then(Value::as_object_mut) {
                let mut shrunk = false;
                for key in [
                    "equity_structure",
                    "key_personnel",
                    "investments",
                    "recent_changes",
                ] {
                    if let Some(arr) = report.get_mut(key).and_then(Value::as_array_mut)
                        && !arr.is_empty()
                    {
                        arr.truncate(arr.len() / 2);
                        shrunk = true;
                    }
                }
                if !shrunk
                    && let Some(risk) = report.get_mut("risk_info").and_then(Value::as_object_mut)
                {
                    for item in risk.values_mut() {
                        if let Some(arr) = item.get_mut("records").and_then(Value::as_array_mut)
                            && !arr.is_empty()
                        {
                            arr.truncate(arr.len() / 2);
                            shrunk = true;
                        }
                    }
                }
                if shrunk {
                    report.insert("truncated".to_string(), json!(true));
                    continue;
                }
            }
            if obj.remove("report").is_some() {
                obj.insert("report_truncated".to_string(), json!(true));
                obj.insert(
                    "message".to_string(),
                    json!("报告内容过长已省略；完整报告已保存，请通过 report_id 查询或导出"),
                );
                continue;
            }
        }
        return text.chars().take(max_chars).collect();
    }
}

#[async_trait]
impl Tool for DueDiligenceTool {
    fn name(&self) -> &str {
        DUE_DILIGENCE_TOOL_NAME
    }

    fn description(&self) -> &str {
        DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "company": {
                    "type": "string",
                    "description": "中文企业名称（必填）。先通过企业搜索确认主体；搜索到多个候选时返回候选列表。"
                },
                "entid": {
                    "type": "string",
                    "description": "可选：用户从候选列表中选定的企业标识；提供后直接按该企业查询各维度，不再猜测。"
                },
                "max_queries": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DUE_DILIGENCE_QUERIES,
                    "default": DEFAULT_DUE_DILIGENCE_MAX_QUERIES,
                    "description": "本次尽调允许的风鸟查询总次数上限（默认 50，最大 100）；用完即停止并生成部分报告。"
                },
                "project_id": {
                    "type": "string",
                    "description": "可选项目归属，必须与调用者项目一致，不能放宽调用者归属。"
                },
                "session_id": {
                    "type": "string",
                    "description": "可选会话归属，必须与调用者会话一致，不能放宽调用者归属。"
                }
            },
            "required": ["company"]
        })
    }

    fn is_read_only(&self, _input: &Value) -> bool {
        // Writes the report asset and company/person nodes.
        false
    }

    fn is_concurrency_safe(&self, _input: &Value) -> bool {
        // External API with a shared daily quota; sequential execution keeps budget predictable.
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
            Err(msg) => return Ok(ToolResult::error(format!("due_diligence: {msg}"))),
        };
        let (project_id, session_id) = match resolve_owner(ctx, &input, DUE_DILIGENCE_TOOL_NAME) {
            Ok(owner) => owner,
            Err(msg) => return Ok(ToolResult::error(msg)),
        };
        let base_client = self.client();
        if !base_client.is_configured() {
            return Ok(ToolResult::error(format!(
                "due_diligence: {}",
                CompanyError::NotConfigured
            )));
        }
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
        let cancel_flag = ctx.cancel_flag();
        let outcome = run_due_diligence(
            &base_client,
            &query_ctx,
            &store,
            &args.company,
            args.entid.as_deref(),
            args.max_queries,
            project_id.as_deref(),
            session_id.as_deref(),
            None,
            cancel_flag.as_deref(),
        )
        .await;
        let max_chars = if ctx.max_result_size_chars == 0 {
            MAX_RESULT_CHARS
        } else {
            ctx.max_result_size_chars.min(MAX_RESULT_CHARS)
        };
        match outcome {
            Ok(DueDiligenceOutcome::NeedsSelection {
                company,
                candidates,
                queries_used,
                queries_limit,
            }) => {
                let count = candidates.len();
                let value = json!({
                    "ok": true,
                    "status": "needs_selection",
                    "company": company,
                    "message": "企业搜索返回多个候选，请让用户从 candidates 中选择 entid 后再次调用 due_diligence；未查询任何维度。",
                    "candidates": candidates,
                    "queries_used": queries_used,
                    "queries_limit": queries_limit,
                });
                let text = fit_tool_result(value, max_chars);
                Ok(ToolResult::ok(text).with_summary(format!(
                    "due_diligence: needs selection ({count} candidates)"
                )))
            }
            Ok(DueDiligenceOutcome::Completed {
                report,
                asset_id,
                assets_written,
                company_nodes_written,
            }) => {
                let markdown = report.to_markdown();
                let rating = report.risk_rating.clone();
                let company_name = report.company_name.clone();
                let report_id = report.report_id.clone();
                let report_value = serde_json::to_value(&report).unwrap_or(Value::Null);
                let value = json!({
                    "ok": true,
                    "status": "completed",
                    "report_id": report_id,
                    "asset_id": asset_id,
                    "asset_kind": AssetKind::DueDiligenceReport.as_str(),
                    "assets_written": assets_written,
                    "company_nodes_written": company_nodes_written,
                    "report": report_value,
                    "markdown": markdown,
                });
                let text = fit_tool_result(value, max_chars);
                Ok(ToolResult::ok(text).with_summary(format!(
                    "due_diligence: {company_name} 风险评级 {rating}"
                )))
            }
            Err(err) => Ok(ToolResult::error(format!("due_diligence: {err}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::ce_sources::test_support::{local_policy, start_mock, MockReply, MockRequest};
    use crate::assets::{AssetFilter, AssetSource};
    use crate::tools::contract::ToolContext;

    const TEST_KEY: &str = "TEST_FN_DD_TOOL_KEY_PLACEHOLDER";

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

    fn tool_for(base: &str, key: Option<&str>) -> (DueDiligenceTool, Arc<AssetStore>) {
        let client = CompanyClient::new(format!("{base}/prod-qbb-api"), key.map(str::to_string));
        let store = Arc::new(AssetStore::new(crate::assets::AssetStoreConfig::default()));
        let tool = DueDiligenceTool::with_client(Arc::new(client))
            .with_policy(local_policy())
            .with_assets_store(Arc::clone(&store));
        (tool, store)
    }

    fn mock_reply(req: &MockRequest) -> MockReply {
        assert_eq!(req.query_value("apikey"), Some(TEST_KEY));
        match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"ENTID001","name":"腾讯科技（深圳）有限公司","creditCode":"91440300708461136T","legalPerson":"马化腾","status":"存续"}]}"#,
            ),
            "/prod-qbb-api/skills/dataDimension" => match req.query_value("version").unwrap_or("") {
                "B1" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"entName":"腾讯科技（深圳）有限公司","creditCode":"91440300708461136T","legalPerson":"马化腾","status":"存续"}]}"#,
                ),
                "B2" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"shareholderName":"张三","shareRatio":"60%"}]}"#,
                ),
                "B3" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"name":"马化腾","position":"董事长"}]}"#,
                ),
                "B4" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "B5" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "D1" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "D2" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "D11" => MockReply::json(
                    r#"{"code":200,"msg":"ok","success":true,"data":[{"penaltyNo":"罚字[2025]1号"}]}"#,
                ),
                "C2" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "C3" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                "C4" => MockReply::json(r#"{"code":20000,"msg":"无记录","success":true,"data":null}"#),
                other => MockReply::status(400, format!("unexpected version {other}")),
            },
            other => MockReply::status(404, format!("unexpected path {other}")),
        }
    }

    #[test]
    fn schema_validation_and_flags() {
        let tool = DueDiligenceTool::new();
        assert_eq!(tool.name(), "due_diligence");
        assert!(!tool.description().is_empty());
        let schema = tool.input_schema();
        assert_eq!(schema["required"], json!(["company"]));
        assert_eq!(
            schema["properties"]["max_queries"]["maximum"],
            json!(MAX_DUE_DILIGENCE_QUERIES)
        );
        assert!(!schema.to_string().contains("FN_API_KEY\""));
        let input = json!({"company": "示例科技"});
        assert!(!tool.is_read_only(&input));
        assert!(!tool.is_concurrency_safe(&input));
        assert!(!tool.should_defer());

        let dir = TempDir::new("dd-tool-validate");
        let ctx = test_ctx(&dir);
        assert!(tool.validate_input(&json!({}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "  "}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": 123}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "示例科技", "entid": "bad id"}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "示例科技", "entid": 1}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "示例科技", "max_queries": 0}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "示例科技", "max_queries": 101}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "示例科技", "project_id": 1}), &ctx).is_err());
        assert!(tool.validate_input(&json!({"company": "示例科技"}), &ctx).is_ok());
        assert!(tool.validate_input(
            &json!({"company": "示例科技", "entid": "ENTID_001", "max_queries": 12}),
            &ctx
        ).is_ok());
    }

    #[tokio::test]
    async fn ownership_mismatch_and_missing_credentials_return_errors() {
        let mock = start_mock(mock_reply).await;
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("dd-tool-owner");
        let ctx = test_ctx(&dir);
        let res = tool
            .call(
                json!({"company": "腾讯科技", "project_id": "other-project"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("outside the caller's project scope"), "{}", res.content);
        let res = tool
            .call(
                json!({"company": "腾讯科技", "session_id": "other-session"}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("outside the caller's session scope"), "{}", res.content);
        assert_eq!(mock.request_count(), 0, "ownership errors must not issue requests");
        assert_eq!(store.len(), 0);

        let (unconfigured, store2) = tool_for(&mock.base, None);
        let res = unconfigured
            .call(json!({"company": "腾讯科技"}), &ctx)
            .await
            .unwrap();
        assert!(res.is_error);
        assert!(res.content.contains("FN_API_KEY"), "{}", res.content);
        assert_eq!(mock.request_count(), 0);
        assert_eq!(store2.len(), 0);
    }

    #[tokio::test]
    async fn multiple_candidates_return_needs_selection_without_dimension_queries() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/searchHint" => MockReply::json(
                r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"E1","name":"示例科技有限公司"},{"entid":"E2","name":"示例网络科技有限公司"}]}"#,
            ),
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("dd-tool-select");
        let ctx = test_ctx(&dir);
        let res = tool
            .call(json!({"company": "示例科技"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(!res.content.contains(TEST_KEY));
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["status"], "needs_selection");
        assert_eq!(value["candidates"].as_array().unwrap().len(), 2);
        assert_eq!(value["candidates"][0]["entid"], "E1");
        assert_eq!(mock.request_count(), 1);
        assert_eq!(store.len(), 0);
    }

    #[tokio::test]
    async fn completed_tool_run_returns_report_and_writes_assets() {
        let mock = start_mock(mock_reply).await;
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("dd-tool-report");
        let ctx = test_ctx(&dir);
        let res = tool
            .call(json!({"company": "腾讯科技"}), &ctx)
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        assert!(!res.content.contains(TEST_KEY));
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["status"], "completed");
        assert_eq!(value["asset_kind"], "due_diligence_report");
        assert!(value["report_id"].as_str().unwrap().len() >= 16);
        assert_eq!(value["report"]["company_name"], "腾讯科技（深圳）有限公司");
        // 行政处罚 1 条 => 5 分 => 需要关注.
        assert_eq!(value["report"]["risk_rating"], "需要关注");
        assert_eq!(value["report"]["risk_score"], 5);
        assert!(value["report"]["rating_basis"].as_array().unwrap().len() == 6);
        assert!(value["markdown"].as_str().unwrap().contains("风险评级与依据"));
        assert_eq!(mock.request_count(), 12);

        let report_id = value["report_id"].as_str().unwrap();
        let (nodes, total) = store.list(&AssetFilter {
            kind: Some(AssetKind::DueDiligenceReport),
            project_id: Some("project-1".to_string()),
            session_id: Some("session-1".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(nodes[0].value, report_id);
        assert_eq!(nodes[0].sources[0].source, AssetSource::DueDiligence);
        assert!(nodes[0].attributes["markdown"].as_str().unwrap().contains("## 八、建议"));
    }

    #[tokio::test]
    async fn explicit_entid_runs_without_search_and_honors_max_queries() {
        let mock = start_mock(|req| match req.path.as_str() {
            "/prod-qbb-api/skills/dataDimension" => mock_reply(req),
            other => MockReply::status(404, format!("unexpected {other}")),
        })
        .await;
        // mock_reply asserts apikey present; valid for dimension requests too.
        let (tool, store) = tool_for(&mock.base, Some(TEST_KEY));
        let dir = TempDir::new("dd-tool-entid");
        let ctx = test_ctx(&dir);
        let res = tool
            .call(
                json!({"company": "腾讯科技", "entid": "ENTID001", "max_queries": 3}),
                &ctx,
            )
            .await
            .unwrap();
        assert!(!res.is_error, "{}", res.content);
        let value: Value = serde_json::from_str(&res.content).unwrap();
        assert_eq!(value["status"], "completed");
        assert_eq!(value["report"]["partial"], true);
        assert_eq!(value["report"]["queries_used"], 3);
        assert_eq!(mock.request_count(), 3, "max_queries must cap the entire run");
        assert!(mock.requests().iter().all(|r| r.path.ends_with("/dataDimension")));
        let (_, total) = store.list(&AssetFilter {
            kind: Some(AssetKind::DueDiligenceReport),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
    }

    #[tokio::test]
    async fn explicit_project_scope_is_loaded_for_unscoped_caller() {
        let _home = crate::config::test_support::IsolatedOxsyHome::new(
            "due-diligence-tool-explicit-scope",
        )
        .await;
        let dir = TempDir::new("due-diligence-tool-explicit-scope");
        let session_dir = crate::session::default_session_dir();
        let project = crate::projects::ProjectStore::open(&session_dir)
            .create(&crate::projects::ProjectInput {
                name: "Scoped Due Diligence Project".into(),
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
                json!({"company": "测试科技", "project_id": project.id}),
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
