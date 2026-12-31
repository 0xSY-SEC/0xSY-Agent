//! 风鸟企业信息模块（12 个接口：1 个企业搜索 + 11 个数据维度）。
//!
//! 接口主机以 Skill 包 `scripts/env.mjs` 中的 `BASE_URL` 为准：
//! `https://m.riskbird.com/prod-qbb-api`（可用环境变量 `FN_API_BASE_URL` 覆盖，默认值与该文件
//! 一致，末尾无斜杠）。
//!
//! 安全约束（施工方案 0.3 / 4）：
//! - 凭证只从环境变量 `FN_API_KEY` 读取，不写入任何文件、日志、文档或模型可见输出；
//! - 凭证通过 URL 查询参数 `apikey` 传递（与 Skill 包一致），因此：
//!   - 请求不经过项目流量代理，也不写入流量库（使用 [`super::ce_sources::transport`]，不接收
//!     `TrafficStore`）；
//!   - 错误消息先剥离 URL 查询串并抹掉凭证，不把完整 URL 写入日志或记录；
//!   - 不跟随重定向，避免凭证被带到其他主机；
//! - 响应结构 `{ code, msg, data, success }`：
//!   - `9999` 表示 Key 无效或当日额度用完；提示额度用完时返回 [`CompanyError::QuotaExhausted`]
//!     并停止任务；
//!   - `8888` 表示企业 ID 或参数错误（[`CompanyError::InvalidParam`]）；
//!   - `20000` 表示查询成功但没有记录（[`CompanyDimensionData::no_records`]）；
//! - 一次任务中的查询次数有上限（默认 [`COMPANY_MAX_QUERIES_PER_TASK`] 次），超过后返回
//!   [`CompanyError::BudgetExhausted`] 并提示需要用户确认。

use super::ce_sources::transport::{self, TransportRequest};
use super::ce_sources::{CeQueryContext, SecretString};
use crate::assets::{AssetDraft, AssetKind, AssetSource, AssetSourceRecord, AssetStore};
use crate::fetch::http::redact_url;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use url::Url;

/// 风鸟凭证的环境变量名（只从该环境变量读取 Key）。
pub const FENGNIAO_API_KEY_ENV: &str = "FN_API_KEY";
/// 覆盖接口基地址的环境变量名（与 Skill 包 `env.mjs` 一致）。
pub const FENGNIAO_BASE_URL_ENV: &str = "FN_API_BASE_URL";
/// 接口默认基地址（来自 Skill 包 `scripts/env.mjs` 的 `BASE_URL`）。
pub const FENGNIAO_DEFAULT_BASE_URL: &str = "https://m.riskbird.com/prod-qbb-api";
/// 企业搜索接口路径。
pub const FENGNIAO_SEARCH_PATH: &str = "/skills/searchHint";
/// 数据维度接口路径。
pub const FENGNIAO_DIMENSION_PATH: &str = "/skills/dataDimension";
/// 单次任务默认允许的风鸟查询次数上限，避免耗尽当日额度。
pub const COMPANY_MAX_QUERIES_PER_TASK: usize = 50;
/// 风鸟默认接口主机（固定受信主机清单；`FN_API_BASE_URL`/构造函数覆盖成清单外主机时，
/// 请求仍需通过项目授权范围校验）。
pub const FENGNIAO_TRUSTED_HOSTS: &[&str] = &["m.riskbird.com"];

/// 环境变量值中表示“未配置”的占位符（与 Skill 包一致）。
const PLACEHOLDER_API_KEY: &str = "YOUR_API_KEY";

/// 规范化 API Key 原始值：空白或占位符视为未配置。
pub(crate) fn normalize_api_key(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed == PLACEHOLDER_API_KEY {
        return None;
    }
    Some(trimmed.to_string())
}

/// 规范化接口基地址：空值回退到默认值，去掉末尾斜杠（与 Skill 包 `env.mjs` 一致）。
pub(crate) fn normalize_base_url(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        Some(value) => value.trim_end_matches('/').to_string(),
        None => FENGNIAO_DEFAULT_BASE_URL.to_string(),
    }
}

/// 从环境变量 `FN_API_KEY` 读取凭证（配置文件未保存风鸟 Key 时的回退来源）。
pub fn api_key_from_env() -> Option<String> {
    normalize_api_key(std::env::var(FENGNIAO_API_KEY_ENV).ok().as_deref())
}

/// 读取指定工作目录对应配置中保存的风鸟 Key（`settings.json` 的 `fengniao_key`；用户配置
/// + 该目录项目配置，项目配置优先；只读取该字段，不因其它配置项异常而失效）。
fn api_key_from_settings_for_cwd(cwd: &std::path::Path) -> Option<String> {
    let project_path = cwd.join(".0xsy").join("settings.json");
    if let Ok(Some(project)) = crate::config::read_settings_file(&project_path)
        && let Some(key) = normalize_api_key(project.fengniao_key.as_deref())
    {
        return Some(key);
    }
    let user_path = crate::config::oxsy_home_dir().map(|home| home.join("settings.json"));
    if let Some(path) = user_path
        && let Ok(Some(user)) = crate::config::read_settings_file(&path)
    {
        return normalize_api_key(user.fengniao_key.as_deref());
    }
    None
}

fn api_key_from_settings() -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    api_key_from_settings_for_cwd(&cwd)
}

/// 凭证优先级：配置文件保存的值优先（空值视为未保存），没有时回退环境变量。
fn pick_configured_key(saved: Option<String>, env_fallback: Option<String>) -> Option<String> {
    normalize_api_key(saved.as_deref()).or_else(|| normalize_api_key(env_fallback.as_deref()))
}

/// 当前生效的风鸟凭证：配置文件保存的值优先，未保存时回退环境变量 `FN_API_KEY`。
pub fn configured_api_key() -> Option<String> {
    pick_configured_key(api_key_from_settings(), api_key_from_env())
}

/// 指定工作目录下生效的风鸟凭证（配置文件保存的值优先，未保存时回退 `FN_API_KEY`）。
pub fn configured_api_key_for_cwd(cwd: &std::path::Path) -> Option<String> {
    pick_configured_key(api_key_from_settings_for_cwd(cwd), api_key_from_env())
}

/// 当前是否已配置风鸟凭证（配置项或环境变量）。
pub fn is_configured_from_config_or_env() -> bool {
    configured_api_key().is_some()
}

/// 指定工作目录下是否已配置风鸟凭证（配置项或环境变量）。
pub fn is_configured_for_cwd(cwd: &std::path::Path) -> bool {
    configured_api_key_for_cwd(cwd).is_some()
}

/// 从环境变量 `FN_API_BASE_URL`（缺省为 Skill 包 `BASE_URL`）解析接口基地址。
pub fn base_url_from_env() -> String {
    normalize_base_url(std::env::var(FENGNIAO_BASE_URL_ENV).ok().as_deref())
}

/// 风鸟企业信息的 11 个数据维度（`version` 参数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompanyDimension {
    BasicInfo,
    Shareholders,
    Executives,
    Investments,
    Changes,
    Executed,
    Dishonest,
    LimitConsumption,
    AbnormalOperation,
    SeriousIllegal,
    AdministrativePenalty,
}

impl CompanyDimension {
    /// 全部 11 个维度。
    pub const ALL: [CompanyDimension; 11] = [
        CompanyDimension::BasicInfo,
        CompanyDimension::Shareholders,
        CompanyDimension::Executives,
        CompanyDimension::Investments,
        CompanyDimension::Changes,
        CompanyDimension::Executed,
        CompanyDimension::Dishonest,
        CompanyDimension::LimitConsumption,
        CompanyDimension::AbnormalOperation,
        CompanyDimension::SeriousIllegal,
        CompanyDimension::AdministrativePenalty,
    ];

    /// 工具动作名 / 内部标识。
    pub fn id(self) -> &'static str {
        match self {
            CompanyDimension::BasicInfo => "basic_info",
            CompanyDimension::Shareholders => "shareholders",
            CompanyDimension::Executives => "executives",
            CompanyDimension::Investments => "investments",
            CompanyDimension::Changes => "changes",
            CompanyDimension::Executed => "executed",
            CompanyDimension::Dishonest => "dishonest",
            CompanyDimension::LimitConsumption => "limit_consumption",
            CompanyDimension::AbnormalOperation => "abnormal_operation",
            CompanyDimension::SeriousIllegal => "serious_illegal",
            CompanyDimension::AdministrativePenalty => "administrative_penalty",
        }
    }

    /// `dataDimension` 的 `version` 参数值。
    pub fn version(self) -> &'static str {
        match self {
            CompanyDimension::BasicInfo => "B1",
            CompanyDimension::Shareholders => "B2",
            CompanyDimension::Executives => "B3",
            CompanyDimension::Investments => "B4",
            CompanyDimension::Changes => "B5",
            CompanyDimension::Executed => "C2",
            CompanyDimension::Dishonest => "C3",
            CompanyDimension::LimitConsumption => "C4",
            CompanyDimension::AbnormalOperation => "D1",
            CompanyDimension::SeriousIllegal => "D2",
            CompanyDimension::AdministrativePenalty => "D11",
        }
    }

    /// 中文展示名称。
    pub fn label(self) -> &'static str {
        match self {
            CompanyDimension::BasicInfo => "企业基本信息",
            CompanyDimension::Shareholders => "股东",
            CompanyDimension::Executives => "高管",
            CompanyDimension::Investments => "对外投资",
            CompanyDimension::Changes => "工商变更",
            CompanyDimension::Executed => "被执行人",
            CompanyDimension::Dishonest => "失信被执行人",
            CompanyDimension::LimitConsumption => "限制高消费",
            CompanyDimension::AbnormalOperation => "经营异常",
            CompanyDimension::SeriousIllegal => "严重违法",
            CompanyDimension::AdministrativePenalty => "行政处罚",
        }
    }

    /// 由动作名查找维度。
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.id() == id)
    }
}

/// 企业搜索命中的一条记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanySearchHit {
    pub entid: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legal_person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// 一个数据维度的查询结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompanyDimensionData {
    pub dimension: CompanyDimension,
    pub entid: String,
    /// 原始记录（保持响应中的对象结构，供展示与资产节点转换使用）。
    pub records: Vec<Value>,
    /// 接口明确返回 `20000`（查询成功但没有记录）。
    pub no_records: bool,
}

impl CompanyDimensionData {
    /// 是否没有任何记录（包括 `20000` 或空列表）。
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// 风鸟接口错误。`Display` 消息均已脱敏，不含凭证。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanyError {
    /// 环境变量 `FN_API_KEY` 未配置。
    NotConfigured,
    /// 本地参数校验失败（未发出请求）。
    InvalidArgument(String),
    /// 单次任务查询次数达到上限，需要用户确认。
    BudgetExhausted { used: usize, limit: usize },
    /// code 9999 且提示额度用完：必须停止任务。
    QuotaExhausted { message: String },
    /// code 9999 但未提示额度（API Key 无效或额度用完）：停止任务并提示检查凭证。
    AuthOrQuota { message: String },
    /// code 8888：企业 ID 或参数错误。
    InvalidParam { message: String },
    /// 其他业务错误。
    Api { code: Option<i64>, message: String },
    /// 传输 / HTTP 层错误（已脱敏）。
    Http(String),
    /// 响应解析失败（已脱敏）。
    Parse(String),
}

impl CompanyError {
    /// 是否应停止当前任务的风鸟查询。
    pub fn stops_task(&self) -> bool {
        matches!(
            self,
            CompanyError::NotConfigured
                | CompanyError::BudgetExhausted { .. }
                | CompanyError::QuotaExhausted { .. }
                | CompanyError::AuthOrQuota { .. }
        )
    }

    /// 是否需要用户确认后才能继续。
    pub fn needs_user_confirmation(&self) -> bool {
        matches!(self, CompanyError::BudgetExhausted { .. })
    }
}

impl fmt::Display for CompanyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompanyError::NotConfigured => write!(
                f,
                "风鸟凭证未配置：请在设置中保存风鸟 Key，或设置环境变量 {FENGNIAO_API_KEY_ENV} 后重试（配置文件中保存的值优先生效）"
            ),
            CompanyError::InvalidArgument(reason) => write!(f, "参数错误：{reason}"),
            CompanyError::BudgetExhausted { used, limit } => write!(
                f,
                "已完成 {used} 次风鸟企业信息查询，达到单次任务上限 {limit} 次，已停止查询；继续查询需要用户确认"
            ),
            CompanyError::QuotaExhausted { message } => write!(
                f,
                "风鸟接口提示当日额度已用完，已停止本次任务的查询，请用户确认或等待额度恢复后重试：{message}"
            ),
            CompanyError::AuthOrQuota { message } => write!(
                f,
                "风鸟接口返回 code 9999（API Key 无效或当日额度用完），已停止本次任务的查询，请检查设置中的风鸟 Key 或环境变量 {FENGNIAO_API_KEY_ENV}，并等待额度恢复：{message}"
            ),
            CompanyError::InvalidParam { message } => {
                write!(f, "风鸟接口返回参数错误（code 8888）：{message}")
            }
            CompanyError::Api { code, message } => match code {
                Some(code) => write!(f, "风鸟接口返回错误（code {code}）：{message}"),
                None => write!(f, "风鸟接口返回错误：{message}"),
            },
            CompanyError::Http(message) => write!(f, "风鸟请求失败：{message}"),
            CompanyError::Parse(message) => write!(f, "风鸟响应解析失败：{message}"),
        }
    }
}

impl std::error::Error for CompanyError {}

/// 单次任务的风鸟查询预算（线程安全）。
#[derive(Debug)]
pub struct CompanyQueryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl CompanyQueryBudget {
    pub fn new(limit: usize) -> Self {
        Self { limit, used: AtomicUsize::new(0) }
    }

    /// 默认单次任务预算（[`COMPANY_MAX_QUERIES_PER_TASK`] 次）。
    pub fn per_task() -> Self {
        Self::new(COMPANY_MAX_QUERIES_PER_TASK)
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::SeqCst)
    }

    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.used())
    }

    /// 占用一次查询额度；超过上限返回 [`CompanyError::BudgetExhausted`]。
    pub fn try_consume(&self) -> Result<(), CompanyError> {
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current < self.limit).then_some(current + 1)
            })
            .map(|_| ())
            .map_err(|_| CompanyError::BudgetExhausted { used: self.used(), limit: self.limit })
    }
}

/// 风鸟凭证来源：静态注入（测试/嵌入）或动态读取（配置优先，回退 `FN_API_KEY`）。
#[derive(Clone)]
enum CompanyKeySource {
    Static(Option<SecretString>),
    Dynamic,
}

impl fmt::Debug for CompanyKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompanyKeySource::Static(key) => f
                .debug_struct("Static")
                .field("configured", &key.is_some())
                .finish(),
            CompanyKeySource::Dynamic => f.write_str("Dynamic"),
        }
    }
}

impl CompanyKeySource {
    fn resolve(&self) -> Option<SecretString> {
        match self {
            CompanyKeySource::Static(key) => key.clone(),
            CompanyKeySource::Dynamic => configured_api_key().and_then(SecretString::new),
        }
    }
}

/// 风鸟企业信息客户端。
#[derive(Clone)]
pub struct CompanyClient {
    base_url: String,
    key_source: CompanyKeySource,
    budget: Arc<CompanyQueryBudget>,
}

impl fmt::Debug for CompanyClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompanyClient")
            .field("base_url", &self.base_url)
            .field("configured", &self.is_configured())
            .field("budget_limit", &self.budget.limit())
            .finish()
    }
}

impl CompanyClient {
    /// 生产入口：凭证优先读取配置文件中保存的 `fengniao_key`，未保存时回退环境变量
    /// `FN_API_KEY`（每次请求按需读取，保存/修改后立即生效）；基地址取 `BASE_URL`
    /// （`FN_API_BASE_URL` 覆盖或默认值），预算默认 [`COMPANY_MAX_QUERIES_PER_TASK`] 次。
    pub fn from_env() -> Self {
        Self::dynamic(base_url_from_env())
    }

    /// 动态凭证来源客户端（每次请求按需读取配置/环境变量；测试或自定义基地址使用）。
    pub fn dynamic(base_url: impl Into<String>) -> Self {
        let base = base_url.into();
        Self {
            base_url: normalize_base_url(Some(base.as_str())),
            key_source: CompanyKeySource::Dynamic,
            budget: Arc::new(CompanyQueryBudget::per_task()),
        }
    }

    /// 指定基地址与凭证创建客户端（测试与嵌入使用；生产请用 [`CompanyClient::from_env`]）。
    pub fn new(base_url: impl Into<String>, api_key: Option<String>) -> Self {
        let base = base_url.into();
        Self {
            base_url: normalize_base_url(Some(base.as_str())),
            key_source: CompanyKeySource::Static(api_key.and_then(SecretString::new)),
            budget: Arc::new(CompanyQueryBudget::per_task()),
        }
    }

    /// 替换查询预算（用于按任务控制额度或测试）。
    pub fn with_budget(mut self, budget: Arc<CompanyQueryBudget>) -> Self {
        self.budget = budget;
        self
    }

    /// 克隆客户端并分配一份全新的单次调用预算（计数从 0 开始，上限沿用当前客户端预算，
    /// 默认 [`COMPANY_MAX_QUERIES_PER_TASK`]）。供工具每次调用单独计数使用。
    pub fn fresh_budget(&self) -> Self {
        Self {
            base_url: self.base_url.clone(),
            key_source: self.key_source.clone(),
            budget: Arc::new(CompanyQueryBudget::new(self.budget.limit())),
        }
    }

    /// 是否已配置凭证（动态来源每次调用重新读取配置/环境变量）。
    pub fn is_configured(&self) -> bool {
        self.key_source.resolve().is_some()
    }

    /// 当前接口基地址（不含凭证）。
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// 当前查询预算。
    pub fn budget(&self) -> &Arc<CompanyQueryBudget> {
        &self.budget
    }

    /// 查询企业搜索提示（`/skills/searchHint`）。`keyword` 必须是中文。
    pub async fn search_hint(
        &self,
        ctx: &CeQueryContext<'_>,
        keyword: &str,
    ) -> Result<Vec<CompanySearchHit>, CompanyError> {
        let keyword = validate_search_keyword(keyword)?;
        match self
            .request_envelope(ctx, FENGNIAO_SEARCH_PATH, &[("key", keyword.as_str())])
            .await?
        {
            EnvelopeResult::NoRecords => Ok(Vec::new()),
            EnvelopeResult::Records(data) => Ok(parse_search_hits(&data)),
        }
    }

    /// 查询一个数据维度（`/skills/dataDimension?version=...&entid=...`）。
    pub async fn fetch_dimension(
        &self,
        ctx: &CeQueryContext<'_>,
        entid: &str,
        dimension: CompanyDimension,
    ) -> Result<CompanyDimensionData, CompanyError> {
        let entid = validate_entid(entid)?;
        let outcome = self
            .request_envelope(
                ctx,
                FENGNIAO_DIMENSION_PATH,
                &[("version", dimension.version()), ("entid", entid.as_str())],
            )
            .await?;
        match outcome {
            EnvelopeResult::NoRecords => Ok(CompanyDimensionData {
                dimension,
                entid,
                records: Vec::new(),
                no_records: true,
            }),
            EnvelopeResult::Records(data) => {
                let records = extract_records(&data);
                let no_records = records.is_empty();
                Ok(CompanyDimensionData {
                    dimension,
                    entid,
                    records,
                    no_records,
                })
            }
        }
    }

    /// 依次查询多个维度；遇到额度用完 / 凭证错误 / 预算上限时立即停止。
    pub async fn fetch_dimensions(
        &self,
        ctx: &CeQueryContext<'_>,
        entid: &str,
        dimensions: &[CompanyDimension],
    ) -> Vec<(CompanyDimension, Result<CompanyDimensionData, CompanyError>)> {
        let mut results = Vec::new();
        for dimension in dimensions {
            let outcome = self.fetch_dimension(ctx, entid, *dimension).await;
            let stop = outcome.as_ref().err().is_some_and(CompanyError::stops_task);
            results.push((*dimension, outcome));
            if stop {
                break;
            }
        }
        results
    }

    /// 发送请求并解析统一信封 `{ code, msg, data, success }`。
    async fn request_envelope(
        &self,
        ctx: &CeQueryContext<'_>,
        path: &str,
        params: &[(&str, &str)],
    ) -> Result<EnvelopeResult, CompanyError> {
        let key = self.key_source.resolve().ok_or(CompanyError::NotConfigured)?;
        let key_str = key.expose();
        let secrets = vec![key_str.to_string()];
        let url = build_company_url(&self.base_url, path, params, key_str)?;
        // 本地参数与地址校验通过后才消耗预算、发请求。
        self.budget.try_consume()?;
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let request = TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: ctx.policy,
            scope: ctx.scope,
            trusted_hosts: FENGNIAO_TRUSTED_HOSTS,
            secrets: &secrets,
        };
        let resp = transport::send(request).await.map_err(|err| {
            CompanyError::Http(transport::scrub_text(&err.to_string(), &secrets))
        })?;
        let parsed: Option<Value> = serde_json::from_str(&resp.body).ok();
        if !(200..300).contains(&resp.status) {
            // 非 2xx 时也识别 9999 / 8888 业务错误（例如网关透传的业务信封）。
            if let Some(value) = parsed.as_ref()
                && matches!(envelope_code(value), Some(9999) | Some(8888))
            {
                return interpret_envelope(value, &secrets);
            }
            return Err(CompanyError::Http(transport::http_status_error(
                "风鸟",
                &url,
                resp.status,
                &resp.body,
                &secrets,
            )));
        }
        let value = parsed.ok_or_else(|| {
            CompanyError::Parse(transport::parse_error(
                "风鸟",
                &url,
                "响应不是合法 JSON",
                &secrets,
            ))
        })?;
        interpret_envelope(&value, &secrets)
    }
}

enum EnvelopeResult {
    Records(Value),
    NoRecords,
}

fn build_company_url(
    base_url: &str,
    path: &str,
    params: &[(&str, &str)],
    api_key: &str,
) -> Result<String, CompanyError> {
    let full = format!("{}{}", base_url.trim_end_matches('/'), path);
    let mut url = Url::parse(&full)
        .map_err(|_| CompanyError::InvalidArgument("风鸟接口地址配置不合法".to_string()))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
        // 风鸟接口要求通过 URL 参数 apikey 传递鉴权信息（与 Skill 包一致）。
        pairs.append_pair("apikey", api_key);
    }
    Ok(url.into())
}

fn envelope_code(value: &Value) -> Option<i64> {
    match value.get("code") {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_u64().and_then(|v| i64::try_from(v).ok())),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn is_quota_message(message: &str) -> bool {
    let lower = message.to_lowercase();
    ["额度", "用完", "耗尽", "限额", "次数", "quota", "exceed", "limit", "used up", "expired", "过期"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn interpret_envelope(value: &Value, secrets: &[String]) -> Result<EnvelopeResult, CompanyError> {
    let code = envelope_code(value);
    let raw_msg = ["msg", "message", "error"]
        .iter()
        .find_map(|k| value.get(*k).and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_string();
    let msg = transport::scrub_text(&raw_msg, secrets);
    match code {
        Some(9999) => {
            if is_quota_message(&msg) {
                Err(CompanyError::QuotaExhausted { message: msg })
            } else {
                Err(CompanyError::AuthOrQuota { message: msg })
            }
        }
        Some(8888) => Err(CompanyError::InvalidParam {
            message: if msg.is_empty() {
                "企业 ID 或参数错误".to_string()
            } else {
                msg
            },
        }),
        Some(20000) => Ok(EnvelopeResult::NoRecords),
        _ => {
            let success = value.get("success").and_then(Value::as_bool);
            let data = value.get("data").cloned().unwrap_or(Value::Null);
            let accepted = success == Some(true)
                || code == Some(200)
                || code == Some(0)
                || (success.is_none() && code.is_none() && value.get("data").is_some());
            if accepted {
                Ok(EnvelopeResult::Records(data))
            } else if success == Some(false) || code.is_some() {
                Err(CompanyError::Api {
                    code,
                    message: if msg.is_empty() { "未知错误".to_string() } else { msg },
                })
            } else {
                Err(CompanyError::Parse("响应缺少 code/success 字段".to_string()))
            }
        }
    }
}

fn validate_search_keyword(raw: &str) -> Result<String, CompanyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CompanyError::InvalidArgument(
            "企业搜索关键词不能为空".to_string(),
        ));
    }
    if trimmed.chars().count() > 100 {
        return Err(CompanyError::InvalidArgument(
            "企业搜索关键词过长（最多 100 个字符）".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(CompanyError::InvalidArgument(
            "企业搜索关键词包含控制字符".to_string(),
        ));
    }
    let has_cjk = trimmed
        .chars()
        .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
    if !has_cjk {
        return Err(CompanyError::InvalidArgument(
            "企业搜索关键词必须是中文（企业简称或全称）".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_entid(raw: &str) -> Result<String, CompanyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CompanyError::InvalidArgument(
            "entid 不能为空（请先通过 search 获取企业 entid）".to_string(),
        ));
    }
    if trimmed.len() > 128 {
        return Err(CompanyError::InvalidArgument(
            "entid 过长（最多 128 个字符）".to_string(),
        ));
    }
    let valid = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(CompanyError::InvalidArgument(
            "entid 包含不支持的字符".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// 从响应 `data` 中提取记录列表。兼容数组、带列表键的对象以及表示单条记录的对象。
fn extract_records(data: &Value) -> Vec<Value> {
    match data {
        Value::Null | Value::Bool(_) => Vec::new(),
        Value::Array(items) => items.clone(),
        Value::Object(map) => {
            if map.is_empty() {
                return Vec::new();
            }
            const LIST_KEYS: &[&str] = &[
                "list",
                "records",
                "items",
                "rows",
                "result",
                "results",
                "data",
                "arr",
                "content",
                "shareholderList",
                "executiveList",
                "investList",
                "companyList",
                "searchList",
                "hintList",
            ];
            for key in LIST_KEYS {
                if let Some(inner) = map.get(*key) {
                    match inner {
                        Value::Array(items) => return items.clone(),
                        Value::Object(_) => {
                            let nested = extract_records(inner);
                            if !nested.is_empty() {
                                return nested;
                            }
                        }
                        Value::Null => return Vec::new(),
                        _ => {}
                    }
                }
            }
            vec![data.clone()]
        }
        _ => Vec::new(),
    }
}

fn string_field(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        match map.get(*key) {
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
            Some(Value::Number(n)) => return Some(n.to_string()),
            _ => {}
        }
    }
    None
}

/// 在记录的顶层与常见嵌套对象（`baseInfo` / `basicInfo` / `base` / `info`）中查找字段。
fn string_field_deep(record: &Value, keys: &[&str]) -> Option<String> {
    let map = record.as_object()?;
    if let Some(found) = string_field(map, keys) {
        return Some(found);
    }
    for nested_key in ["baseInfo", "basicInfo", "base", "info", "company", "companyInfo"] {
        if let Some(nested) = map.get(nested_key).and_then(Value::as_object)
            && let Some(found) = string_field(nested, keys)
        {
            return Some(found);
        }
    }
    None
}

const ENTID_KEYS: &[&str] = &["entid", "entId", "ent_id", "eid", "companyId", "company_id", "id"];
const NAME_KEYS: &[&str] = &[
    "entName",
    "entname",
    "name",
    "companyName",
    "company_name",
    "entityName",
    "title",
    "label",
    "key",
];
const CREDIT_CODE_KEYS: &[&str] = &[
    "creditCode",
    "credit_code",
    "unifiedSocialCreditCode",
    "socialCreditCode",
    "regNo",
    "reg_no",
    "uscc",
    "regNumber",
];
const LEGAL_PERSON_KEYS: &[&str] = &[
    "legalPerson",
    "legal_person",
    "legalPersonName",
    "operName",
    "oper_name",
    "legalRepresentative",
    "legalRep",
];
const STATUS_KEYS: &[&str] = &[
    "status",
    "regStatus",
    "reg_status",
    "operStatus",
    "companyStatus",
    "state",
];

fn search_hit_from_value(record: &Value) -> Option<CompanySearchHit> {
    let map = record.as_object()?;
    let entid = string_field(map, ENTID_KEYS)?;
    let name = string_field(map, NAME_KEYS)
        .or_else(|| string_field_deep(record, NAME_KEYS))
        .unwrap_or_else(|| entid.clone());
    Some(CompanySearchHit {
        entid,
        name,
        credit_code: string_field_deep(record, CREDIT_CODE_KEYS),
        legal_person: string_field_deep(record, LEGAL_PERSON_KEYS),
        status: string_field_deep(record, STATUS_KEYS),
    })
}

fn parse_search_hits(data: &Value) -> Vec<CompanySearchHit> {
    let mut hits: Vec<CompanySearchHit> = Vec::new();
    for record in extract_records(data) {
        if let Some(hit) = search_hit_from_value(&record)
            && !hits.iter().any(|h| h.entid == hit.entid)
        {
            hits.push(hit);
        }
    }
    hits
}

// ---------------------------------------------------------------------------
// 资产节点转换
// ---------------------------------------------------------------------------

/// 转换后的资产节点类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompanyNodeKind {
    Enterprise,
    Person,
}

/// 可写入资产数据层的企业节点 / 人员节点草稿。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompanyAssetNode {
    pub kind: CompanyNodeKind,
    /// 节点标识值（企业：entid / 统一社会信用代码 / 名称；人员：姓名）。
    pub key: String,
    pub name: String,
    /// 来源维度（`search` 或维度 id）。
    pub source_dimension: String,
    /// 关系/角色（股东、高管、对外投资、法定代表人等）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// 节点属性（来源企业、比例、金额、职务等）。
    pub properties: Value,
}

fn push_node(nodes: &mut Vec<CompanyAssetNode>, node: CompanyAssetNode) {
    let duplicated = nodes.iter().any(|existing| {
        existing.kind == node.kind
            && existing.key == node.key
            && existing.source_dimension == node.source_dimension
            && existing.role == node.role
    });
    if !duplicated {
        nodes.push(node);
    }
}

fn properties_without_nulls(entries: Vec<(&str, Option<String>)>) -> Value {
    let mut map = Map::new();
    for (key, value) in entries {
        if let Some(value) = value {
            map.insert(key.to_string(), Value::String(value));
        }
    }
    Value::Object(map)
}

/// 把企业搜索命中记录转换为企业节点（同时把法定代表人转换为人员节点）。
pub fn search_hits_to_asset_nodes(hits: &[CompanySearchHit]) -> Vec<CompanyAssetNode> {
    let mut nodes = Vec::new();
    for hit in hits {
        push_node(
            &mut nodes,
            CompanyAssetNode {
                kind: CompanyNodeKind::Enterprise,
                key: hit.entid.clone(),
                name: hit.name.clone(),
                source_dimension: "search".to_string(),
                role: None,
                properties: properties_without_nulls(vec![
                    ("entid", Some(hit.entid.clone())),
                    ("credit_code", hit.credit_code.clone()),
                    ("legal_person", hit.legal_person.clone()),
                    ("status", hit.status.clone()),
                ]),
            },
        );
        if let Some(legal_person) = hit.legal_person.as_deref() {
            push_node(
                &mut nodes,
                CompanyAssetNode {
                    kind: CompanyNodeKind::Person,
                    key: legal_person.to_string(),
                    name: legal_person.to_string(),
                    source_dimension: "search".to_string(),
                    role: Some("法定代表人".to_string()),
                    properties: json!({
                        "company_entid": hit.entid,
                        "company_name": hit.name,
                    }),
                },
            );
        }
    }
    nodes
}

fn classify_shareholder(name: &str, type_text: Option<&str>) -> CompanyNodeKind {
    if let Some(t) = type_text {
        let lower = t.to_lowercase();
        if t.contains("自然人") || t.contains("个人") || lower.contains("person") || lower.contains("natural") {
            return CompanyNodeKind::Person;
        }
        if t.contains("公司")
            || t.contains("企业")
            || t.contains("法人")
            || t.contains("机构")
            || t.contains("合伙")
            || lower.contains("company")
            || lower.contains("enterprise")
            || lower.contains("institution")
            || lower.contains("org")
        {
            return CompanyNodeKind::Enterprise;
        }
    }
    let enterprise_markers = ["公司", "企业", "集团", "合伙", "事务所", "研究院", "中心", "银行", "基金", "厂", "学校"];
    if enterprise_markers.iter().any(|m| name.contains(m)) {
        CompanyNodeKind::Enterprise
    } else {
        CompanyNodeKind::Person
    }
}

/// 把一个维度的查询结果转换为企业节点和人员节点。
///
/// - `B1` 企业基本信息：企业节点 + 法定代表人人员节点；
/// - `B2` 股东：自然人股东转换为人员节点，法人股东转换为企业节点；
/// - `B3` 高管：人员节点；
/// - `B4` 对外投资：被投资企业转换为企业节点；
/// - `B5` 及风险类维度（`C2`–`D11`）：归属到被查询企业的企业节点属性。
pub fn dimension_to_asset_nodes(
    entid: &str,
    company_name: Option<&str>,
    dimension: CompanyDimension,
    data: &CompanyDimensionData,
) -> Vec<CompanyAssetNode> {
    let mut nodes = Vec::new();
    if data.records.is_empty() {
        return nodes;
    }
    let company_label = company_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(entid);
    let dimension_id = dimension.id().to_string();
    let company_props = |extra: Value| -> Value {
        let mut map = Map::new();
        map.insert("entid".to_string(), json!(entid));
        map.insert("company_name".to_string(), json!(company_label));
        if let Value::Object(extra_map) = extra {
            for (k, v) in extra_map {
                map.insert(k, v);
            }
        }
        Value::Object(map)
    };

    match dimension {
        CompanyDimension::BasicInfo => {
            let record = &data.records[0];
            let name = string_field_deep(record, NAME_KEYS)
                .unwrap_or_else(|| company_label.to_string());
            let legal_person = string_field_deep(record, LEGAL_PERSON_KEYS);
            let credit_code = string_field_deep(record, CREDIT_CODE_KEYS);
            let registered_capital = string_field_deep(
                record,
                &["regCapital", "reg_capital", "registeredCapital", "capital"],
            );
            let establish_date = string_field_deep(
                record,
                &["establishDate", "establish_date", "esDate", "foundDate", "regDate"],
            );
            let status = string_field_deep(record, STATUS_KEYS);
            let address = string_field_deep(
                record,
                &["address", "regAddress", "reg_address", "domicile", "businessAddress"],
            );
            let industry = string_field_deep(record, &["industry", "industryName", "industry_name"]);
            let business_scope = string_field_deep(
                record,
                &["businessScope", "business_scope", "scope", "opScope"],
            );
            let props = company_props(properties_without_nulls(vec![
                ("credit_code", credit_code.clone()),
                ("legal_person", legal_person.clone()),
                ("registered_capital", registered_capital),
                ("establish_date", establish_date),
                ("status", status),
                ("address", address),
                ("industry", industry),
                ("business_scope", business_scope),
            ]));
            push_node(
                &mut nodes,
                CompanyAssetNode {
                    kind: CompanyNodeKind::Enterprise,
                    key: entid.to_string(),
                    name: name.clone(),
                    source_dimension: dimension_id.clone(),
                    role: None,
                    properties: props,
                },
            );
            if let Some(person) = legal_person {
                push_node(
                    &mut nodes,
                    CompanyAssetNode {
                        kind: CompanyNodeKind::Person,
                        key: person.clone(),
                        name: person,
                        source_dimension: dimension_id.clone(),
                        role: Some("法定代表人".to_string()),
                        properties: json!({
                            "company_entid": entid,
                            "company_name": name,
                        }),
                    },
                );
            }
        }
        CompanyDimension::Shareholders => {
            for record in &data.records {
                let Some(map) = record.as_object() else { continue };
                let Some(name) = string_field(map, &[
                    "shareholderName",
                    "shName",
                    "name",
                    "investorName",
                    "holderName",
                    "stockName",
                ]) else {
                    continue;
                };
                let holder_type = string_field(map, &[
                    "shareholderType",
                    "holderType",
                    "investorType",
                    "shType",
                    "type",
                    "entityType",
                ]);
                let kind = classify_shareholder(&name, holder_type.as_deref());
                let ratio = string_field(map, &[
                    "shareRatio",
                    "share_ratio",
                    "ratio",
                    "proportion",
                    "percent",
                    "stakeRatio",
                    "investmentRatio",
                ]);
                let capital = string_field(map, &[
                    "subscribedCapital",
                    "subCapital",
                    "capital",
                    "amount",
                    "subscribedAmount",
                    "contributionAmount",
                ]);
                let date = string_field(map, &[
                    "contributionDate",
                    "subDate",
                    "date",
                    "investmentDate",
                ]);
                let credit_code = string_field(map, CREDIT_CODE_KEYS);
                let key = match kind {
                    CompanyNodeKind::Enterprise => credit_code
                        .clone()
                        .or_else(|| string_field(map, ENTID_KEYS))
                        .unwrap_or_else(|| name.clone()),
                    CompanyNodeKind::Person => name.clone(),
                };
                push_node(
                    &mut nodes,
                    CompanyAssetNode {
                        kind,
                        key,
                        name: name.clone(),
                        source_dimension: dimension_id.clone(),
                        role: Some("股东".to_string()),
                        properties: company_props(properties_without_nulls(vec![
                            ("shareholder_type", holder_type),
                            ("share_ratio", ratio),
                            ("subscribed_capital", capital),
                            ("contribution_date", date),
                            ("credit_code", credit_code),
                        ])),
                    },
                );
            }
        }
        CompanyDimension::Executives => {
            for record in &data.records {
                let Some(map) = record.as_object() else { continue };
                let Some(name) = string_field(map, &[
                    "name",
                    "executiveName",
                    "personName",
                    "managerName",
                    "execName",
                    "person",
                ]) else {
                    continue;
                };
                let position = string_field(map, &[
                    "position",
                    "job",
                    "title",
                    "post",
                    "office",
                    "duty",
                    "executivePosition",
                ]);
                push_node(
                    &mut nodes,
                    CompanyAssetNode {
                        kind: CompanyNodeKind::Person,
                        key: name.clone(),
                        name: name.clone(),
                        source_dimension: dimension_id.clone(),
                        role: position.clone().or_else(|| Some("高管".to_string())),
                        properties: company_props(properties_without_nulls(vec![(
                            "position",
                            position,
                        )])),
                    },
                );
            }
        }
        CompanyDimension::Investments => {
            for record in &data.records {
                let Some(map) = record.as_object() else { continue };
                let Some(name) = string_field(map, &[
                    "name",
                    "investName",
                    "companyName",
                    "entName",
                    "targetName",
                    "investCompanyName",
                    "investeeName",
                ]) else {
                    continue;
                };
                let credit_code = string_field(map, CREDIT_CODE_KEYS);
                let ratio = string_field(map, &[
                    "investmentRatio",
                    "shareRatio",
                    "ratio",
                    "percent",
                    "proportion",
                ]);
                let amount = string_field(map, &[
                    "investmentAmount",
                    "amount",
                    "subscribedCapital",
                ]);
                let status = string_field(map, STATUS_KEYS);
                let legal_person = string_field(map, LEGAL_PERSON_KEYS);
                let key = string_field(map, ENTID_KEYS)
                    .or_else(|| credit_code.clone())
                    .unwrap_or_else(|| name.clone());
                push_node(
                    &mut nodes,
                    CompanyAssetNode {
                        kind: CompanyNodeKind::Enterprise,
                        key,
                        name: name.clone(),
                        source_dimension: dimension_id.clone(),
                        role: Some("对外投资".to_string()),
                        properties: company_props(properties_without_nulls(vec![
                            ("credit_code", credit_code),
                            ("investment_ratio", ratio),
                            ("investment_amount", amount),
                            ("status", status),
                        ])),
                    },
                );
                if let Some(person) = legal_person {
                    push_node(
                        &mut nodes,
                        CompanyAssetNode {
                            kind: CompanyNodeKind::Person,
                            key: person.clone(),
                            name: person,
                            source_dimension: dimension_id.clone(),
                            role: Some("对外投资企业法定代表人".to_string()),
                            properties: json!({
                                "company_entid": entid,
                                "company_name": company_label,
                                "invested_company": name,
                            }),
                        },
                    );
                }
            }
        }
        _ => {
            // 工商变更与风险类维度：记录归属到被查询企业的企业节点属性（最多保留 50 条）。
            let kept: Vec<Value> = data.records.iter().take(50).cloned().collect();
            let props = company_props(json!({
                "record_count": data.records.len(),
                "records": kept,
            }));
            push_node(
                &mut nodes,
                CompanyAssetNode {
                    kind: CompanyNodeKind::Enterprise,
                    key: entid.to_string(),
                    name: company_label.to_string(),
                    source_dimension: dimension_id,
                    role: Some(dimension.label().to_string()),
                    properties: props,
                },
            );
        }
    }
    nodes
}

/// 把一组维度结果转换为资产节点（供工具或收集流程一次性写入资产数据层）。
pub fn dimensions_to_asset_nodes(
    entid: &str,
    company_name: Option<&str>,
    results: &[(CompanyDimension, CompanyDimensionData)],
) -> Vec<CompanyAssetNode> {
    let mut nodes = Vec::new();
    for (dimension, data) in results {
        for node in dimension_to_asset_nodes(entid, company_name, *dimension, data) {
            push_node(&mut nodes, node);
        }
    }
    nodes
}

/// 把企业/人员节点草稿转换为资产数据层的 [`AssetDraft`]（来源 = `company_info`，归属调用者
/// 的项目与会话）。
pub fn asset_node_to_draft(
    node: &CompanyAssetNode,
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> AssetDraft {
    let kind = match node.kind {
        CompanyNodeKind::Enterprise => AssetKind::Company,
        CompanyNodeKind::Person => AssetKind::Person,
    };
    let mut attributes = Map::new();
    attributes.insert("source_dimension".to_string(), json!(node.source_dimension));
    attributes.insert("node_key".to_string(), json!(node.key));
    if let Some(role) = node.role.as_deref() {
        attributes.insert("role".to_string(), json!(role));
    }
    attributes.insert("properties".to_string(), node.properties.clone());
    let record = AssetSourceRecord::new(
        AssetSource::CompanyInfo,
        Some("fengniao".to_string()),
        format!("风鸟企业信息：{}", node.source_dimension),
    );
    AssetDraft::new(kind, node.key.clone(), record)
        .with_label(node.name.clone())
        .with_attributes(attributes)
        .with_owner(
            project_id.map(str::to_string),
            session_id.map(str::to_string),
        )
}

/// 把企业/人员节点写入资产数据层，返回成功写入（新建或合并）的节点数。
pub fn write_company_asset_nodes(
    store: &AssetStore,
    nodes: &[CompanyAssetNode],
    project_id: Option<&str>,
    session_id: Option<&str>,
) -> usize {
    let mut written = 0usize;
    for node in nodes {
        if store
            .upsert(asset_node_to_draft(node, project_id, session_id))
            .is_some()
        {
            written += 1;
        }
    }
    written
}

/// 错误消息辅助：把凭证从任意文本中抹掉（供上层工具/日志使用）。
pub fn scrub_company_text(text: &str, secret: &str) -> String {
    transport::scrub_text(text, &[secret.to_string()])
}

/// 说明：`redact_url` 在本模块用于外部调用方组装安全日志时复用。
pub fn redact_company_url(url: &str) -> String {
    redact_url(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::ce_sources::test_support::{local_policy, start_mock, MockReply};
    use crate::browser::policy::BrowserPolicyConfig;
    use crate::scope::ScopePolicy;
    use std::sync::atomic::AtomicUsize;

    const TEST_KEY: &str = "TEST_FN_KEY_PLACEHOLDER";

    fn client_for(base: &str, key: Option<&str>) -> CompanyClient {
        CompanyClient::new(format!("{base}/prod-qbb-api"), key.map(str::to_string))
    }

    #[test]
    fn env_value_normalization() {
        assert_eq!(normalize_api_key(None), None);
        assert_eq!(normalize_api_key(Some("")), None);
        assert_eq!(normalize_api_key(Some("   ")), None);
        assert_eq!(normalize_api_key(Some("YOUR_API_KEY")), None);
        assert_eq!(normalize_api_key(Some("  TEST_FN_KEY_PLACEHOLDER  ")).as_deref(), Some(TEST_KEY));
        assert_eq!(normalize_base_url(None), FENGNIAO_DEFAULT_BASE_URL);
        assert_eq!(normalize_base_url(Some("  ")), FENGNIAO_DEFAULT_BASE_URL);
        assert_eq!(
            normalize_base_url(Some("https://example.test/api/")),
            "https://example.test/api"
        );
        assert_eq!(FENGNIAO_DEFAULT_BASE_URL, "https://m.riskbird.com/prod-qbb-api");
    }

    #[test]
    fn all_eleven_dimensions_have_versions() {
        let versions: Vec<&str> = CompanyDimension::ALL.iter().map(|d| d.version()).collect();
        assert_eq!(
            versions,
            vec!["B1", "B2", "B3", "B4", "B5", "C2", "C3", "C4", "D1", "D2", "D11"]
        );
        for dim in CompanyDimension::ALL {
            assert_eq!(CompanyDimension::from_id(dim.id()), Some(dim));
        }
    }

    #[tokio::test]
    async fn all_twelve_endpoints_send_expected_requests() {
        let mock = start_mock(|req| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.query_value("apikey"), Some(TEST_KEY));
            match req.path.as_str() {
                "/prod-qbb-api/skills/searchHint" => {
                    assert_eq!(req.query_value("key"), Some("腾讯"));
                    MockReply::json(
                        r#"{"code":200,"msg":"ok","success":true,"data":[{"entid":"ENTID001","name":"腾讯科技（深圳）有限公司","creditCode":"91440300708461136T","legalPerson":"马化腾","status":"存续"}]}"#,
                    )
                }
                "/prod-qbb-api/skills/dataDimension" => {
                    let version = req.query_value("version").unwrap().to_string();
                    assert_eq!(req.query_value("entid"), Some("ENTID001"));
                    let body = json!({
                        "code": 200,
                        "msg": "ok",
                        "success": true,
                        "data": [{"version_seen": version}]
                    });
                    MockReply::json(body.to_string())
                }
                other => MockReply::status(404, format!("unexpected path {other}")),
            }
        })
        .await;
        let client = client_for(&mock.base, Some(TEST_KEY));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);

        let hits = client.search_hint(&ctx, "腾讯").await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entid, "ENTID001");
        assert_eq!(hits[0].name, "腾讯科技（深圳）有限公司");
        assert_eq!(hits[0].credit_code.as_deref(), Some("91440300708461136T"));
        assert_eq!(hits[0].legal_person.as_deref(), Some("马化腾"));

        for dim in CompanyDimension::ALL {
            let data = client.fetch_dimension(&ctx, "ENTID001", dim).await.unwrap();
            assert_eq!(data.dimension, dim);
            assert_eq!(data.entid, "ENTID001");
            assert_eq!(data.records.len(), 1);
            assert_eq!(data.records[0]["version_seen"], dim.version());
            assert!(!data.no_records);
        }
        assert_eq!(mock.request_count(), 12);
        let versions: Vec<String> = mock
            .requests()
            .iter()
            .filter(|r| r.path.ends_with("/dataDimension"))
            .map(|r| r.query_value("version").unwrap().to_string())
            .collect();
        assert_eq!(versions, vec!["B1", "B2", "B3", "B4", "B5", "C2", "C3", "C4", "D1", "D2", "D11"]);
    }

    #[tokio::test]
    async fn envelope_codes_are_mapped() {
        let mock = start_mock(|req| {
            let entid = req.query_value("entid").unwrap_or("");
            match entid {
                "quota" => MockReply::json(
                    r#"{"code":9999,"msg":"今日调用额度已用完","data":null,"success":false}"#,
                ),
                "auth" => MockReply::json(format!(
                    r#"{{"code":9999,"msg":"API Key 无效 {TEST_KEY}","data":null,"success":false}}"#
                )),
                "badparam" => MockReply::json(
                    r#"{"code":8888,"msg":"企业 ID 错误","data":null,"success":false}"#,
                ),
                "none" => MockReply::json(
                    r#"{"code":20000,"msg":"无记录","data":null,"success":true}"#,
                ),
                "apierr" => MockReply::json(
                    r#"{"code":777,"msg":"服务繁忙","data":null,"success":false}"#,
                ),
                _ => MockReply::json(r#"{"code":200,"msg":"ok","data":[],"success":true}"#),
            }
        })
        .await;
        let client = client_for(&mock.base, Some(TEST_KEY));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);

        let err = client
            .fetch_dimension(&ctx, "quota", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::QuotaExhausted { .. }));
        assert!(err.stops_task());
        assert!(!err.to_string().contains(TEST_KEY));

        let err = client
            .fetch_dimension(&ctx, "auth", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::AuthOrQuota { .. }));
        assert!(err.stops_task());
        assert!(!err.to_string().contains(TEST_KEY));

        let err = client
            .fetch_dimension(&ctx, "badparam", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::InvalidParam { .. }));

        let data = client
            .fetch_dimension(&ctx, "none", CompanyDimension::BasicInfo)
            .await
            .unwrap();
        assert!(data.no_records);
        assert!(data.records.is_empty());
        assert!(data.is_empty());

        let err = client
            .fetch_dimension(&ctx, "apierr", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::Api { code: Some(777), .. }));
    }

    #[tokio::test]
    async fn unconfigured_and_invalid_arguments_send_no_request() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[],"success":true}"#)).await;
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);

        let client = client_for(&mock.base, None);
        assert!(!client.is_configured());
        let err = client
            .fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert_eq!(err, CompanyError::NotConfigured);
        assert!(err.to_string().contains("FN_API_KEY"));
        assert!(err.to_string().contains("环境变量"));
        assert_eq!(mock.request_count(), 0);
        assert_eq!(client.budget().used(), 0);

        let client = client_for(&mock.base, Some(TEST_KEY));
        let err = client.search_hint(&ctx, "Tencent").await.unwrap_err();
        assert!(matches!(err, CompanyError::InvalidArgument(_)));
        let err = client.search_hint(&ctx, "   ").await.unwrap_err();
        assert!(matches!(err, CompanyError::InvalidArgument(_)));
        let err = client
            .fetch_dimension(&ctx, "", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::InvalidArgument(_)));
        let err = client
            .fetch_dimension(&ctx, "bad entid&x=1", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::InvalidArgument(_)));
        assert_eq!(mock.request_count(), 0);
        assert_eq!(client.budget().used(), 0);
    }

    #[tokio::test]
    async fn budget_exhausted_stops_queries() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[],"success":true}"#)).await;
        let client = client_for(&mock.base, Some(TEST_KEY))
            .with_budget(Arc::new(CompanyQueryBudget::new(2)));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        assert!(client.fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo).await.is_ok());
        assert!(client.fetch_dimension(&ctx, "ENTID001", CompanyDimension::Shareholders).await.is_ok());
        let err = client
            .fetch_dimension(&ctx, "ENTID001", CompanyDimension::Executives)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::BudgetExhausted { used: 2, limit: 2 }));
        assert!(err.needs_user_confirmation());
        assert!(err.to_string().contains("用户确认"));
        assert_eq!(mock.request_count(), 2);
        assert_eq!(client.budget().remaining(), 0);
    }

    #[tokio::test]
    async fn http_errors_redact_url_and_secret() {
        let mock = start_mock(|req| {
            let echoed = format!(
                "upstream error for path {}?apikey={TEST_KEY}",
                req.path
            );
            MockReply::status(500, echoed)
        })
        .await;
        let client = client_for(&mock.base, Some(TEST_KEY));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let err = client
            .fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, CompanyError::Http(_)));
        assert!(!msg.contains(TEST_KEY), "{msg}");
        assert!(!msg.contains("apikey=TEST"), "{msg}");
        assert!(msg.contains("apikey=***"), "{msg}");
        assert!(!msg.contains("?x="), "{msg}");
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let target = start_mock(|_| MockReply::json(r#"{"code":200,"data":[]}"#)).await;
        let location = format!("{}/evil", target.base);
        let redirector = start_mock(move |_| {
            MockReply::status(302, "").with_header("Location", &location)
        })
        .await;
        let client = client_for(&redirector.base, Some(TEST_KEY));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let err = client
            .fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(matches!(err, CompanyError::Http(_)));
        assert!(err.to_string().contains("重定向"), "{err}");
        assert_eq!(redirector.request_count(), 1);
        assert_eq!(target.request_count(), 0);
        assert!(!err.to_string().contains(TEST_KEY));
    }

    #[tokio::test]
    async fn policy_and_scope_behaviour() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[{"name":"x"}],"success":true}"#)).await;
        let client = client_for(&mock.base, Some(TEST_KEY));

        // 默认策略拦截回环地址（防止 SSRF），不会发出请求。
        let strict_policy = BrowserPolicyConfig::default();
        let strict_ctx = CeQueryContext::new(&strict_policy, None);
        let err = client
            .fetch_dimension(&strict_ctx, "ENTID001", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("blocked by policy"), "{err}");
        assert_eq!(mock.request_count(), 0);

        // 风鸟被覆盖成清单外主机（本地 mock）时，需要经过项目授权范围校验；窄范围拒绝且不发请求。
        let policy = local_policy();
        let narrow = ScopePolicy { domains: vec!["authorized.example".into()], ..ScopePolicy::default() };
        let ctx = CeQueryContext::new(&policy, Some(&narrow));
        let err = client
            .fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("out of scope"), "{err}");
        assert_eq!(mock.request_count(), 0);

        // 授权范围明确允许该主机（回环网段）时放行。
        let allow_local = ScopePolicy { cidrs: vec!["127.0.0.0/8".into()], ..ScopePolicy::default() };
        let ctx = CeQueryContext::new(&policy, Some(&allow_local));
        let data = client
            .fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo)
            .await
            .unwrap();
        assert_eq!(data.records.len(), 1);
        assert_eq!(mock.request_count(), 1);

        // 固定受信主机清单：默认主机 m.riskbird.com 在清单内，窄授权范围时仍可直接查询；
        // 清单外主机仍按项目范围校验。
        assert_eq!(FENGNIAO_TRUSTED_HOSTS, &["m.riskbird.com"]);
        assert!(crate::assets::ce_sources::transport::is_trusted_host(
            "https://m.riskbird.com/prod-qbb-api/skills/searchHint?apikey=PLACEHOLDER",
            FENGNIAO_TRUSTED_HOSTS
        ));
        assert!(!crate::assets::ce_sources::transport::is_trusted_host(
            "http://m.riskbird.com/prod-qbb-api/skills/searchHint?apikey=PLACEHOLDER",
            FENGNIAO_TRUSTED_HOSTS
        ));
        assert!(crate::assets::ce_sources::transport::check_scope(
            "https://m.riskbird.com/prod-qbb-api/skills/searchHint?apikey=PLACEHOLDER",
            &narrow,
            FENGNIAO_TRUSTED_HOSTS
        )
        .is_ok());
        assert!(crate::assets::ce_sources::transport::check_scope(
            "https://evil.example/prod-qbb-api/skills/searchHint?apikey=PLACEHOLDER",
            &narrow,
            FENGNIAO_TRUSTED_HOSTS
        )
        .is_err());
    }

    #[test]
    fn debug_never_contains_key() {
        let client = CompanyClient::new(FENGNIAO_DEFAULT_BASE_URL, Some(TEST_KEY.to_string()));
        let debug = format!("{client:?}");
        assert!(!debug.contains(TEST_KEY));
        assert!(debug.contains("configured: true"));
        assert_eq!(client.base_url(), "https://m.riskbird.com/prod-qbb-api");
    }

    #[test]
    fn search_hits_convert_to_enterprise_and_person_nodes() {
        let hits = vec![CompanySearchHit {
            entid: "ENTID001".into(),
            name: "测试科技有限公司".into(),
            credit_code: Some("91310000TEST".into()),
            legal_person: Some("张三".into()),
            status: Some("存续".into()),
        }];
        let nodes = search_hits_to_asset_nodes(&hits);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].kind, CompanyNodeKind::Enterprise);
        assert_eq!(nodes[0].key, "ENTID001");
        assert_eq!(nodes[0].properties["credit_code"], "91310000TEST");
        assert_eq!(nodes[1].kind, CompanyNodeKind::Person);
        assert_eq!(nodes[1].name, "张三");
        assert_eq!(nodes[1].role.as_deref(), Some("法定代表人"));
    }

    #[test]
    fn basic_info_converts_to_enterprise_and_legal_person() {
        let data = CompanyDimensionData {
            dimension: CompanyDimension::BasicInfo,
            entid: "ENTID001".into(),
            no_records: false,
            records: vec![json!({
                "entName": "测试科技有限公司",
                "creditCode": "91310000TEST",
                "legalPerson": "张三",
                "regCapital": "1000万人民币",
                "establishDate": "2020-01-01",
                "status": "存续",
                "address": "上海市",
                "industry": "软件和信息技术服务业",
                "businessScope": "技术开发"
            })],
        };
        let nodes = dimension_to_asset_nodes("ENTID001", None, CompanyDimension::BasicInfo, &data);
        let enterprise = nodes.iter().find(|n| n.kind == CompanyNodeKind::Enterprise).unwrap();
        assert_eq!(enterprise.name, "测试科技有限公司");
        assert_eq!(enterprise.properties["credit_code"], "91310000TEST");
        assert_eq!(enterprise.properties["legal_person"], "张三");
        assert_eq!(enterprise.properties["status"], "存续");
        let person = nodes.iter().find(|n| n.kind == CompanyNodeKind::Person).unwrap();
        assert_eq!(person.name, "张三");
        assert_eq!(person.role.as_deref(), Some("法定代表人"));
    }

    #[test]
    fn shareholders_and_executives_convert_to_person_and_enterprise_nodes() {
        let shareholders = CompanyDimensionData {
            dimension: CompanyDimension::Shareholders,
            entid: "ENTID001".into(),
            no_records: false,
            records: vec![
                json!({"shareholderName": "张三", "shareholderType": "自然人股东", "shareRatio": "60%"}),
                json!({"shareholderName": "某某投资有限公司", "shareholderType": "企业法人", "shareRatio": "40%", "creditCode": "91310000INV"}),
            ],
        };
        let nodes = dimension_to_asset_nodes("ENTID001", Some("测试科技有限公司"), CompanyDimension::Shareholders, &shareholders);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].kind, CompanyNodeKind::Person);
        assert_eq!(nodes[0].name, "张三");
        assert_eq!(nodes[0].role.as_deref(), Some("股东"));
        assert_eq!(nodes[0].properties["share_ratio"], "60%");
        assert_eq!(nodes[1].kind, CompanyNodeKind::Enterprise);
        assert_eq!(nodes[1].key, "91310000INV");
        assert_eq!(nodes[1].role.as_deref(), Some("股东"));

        let executives = CompanyDimensionData {
            dimension: CompanyDimension::Executives,
            entid: "ENTID001".into(),
            no_records: false,
            records: vec![json!({"name": "李四", "position": "董事"})],
        };
        let nodes = dimension_to_asset_nodes("ENTID001", Some("测试科技有限公司"), CompanyDimension::Executives, &executives);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].kind, CompanyNodeKind::Person);
        assert_eq!(nodes[0].name, "李四");
        assert_eq!(nodes[0].role.as_deref(), Some("董事"));
        assert_eq!(nodes[0].properties["entid"], "ENTID001");
        assert_eq!(nodes[0].properties["company_name"], "测试科技有限公司");
    }

    #[test]
    fn investments_and_risk_dimensions_convert_to_enterprise_nodes() {
        let investments = CompanyDimensionData {
            dimension: CompanyDimension::Investments,
            entid: "ENTID001".into(),
            no_records: false,
            records: vec![json!({"companyName": "被投资企业有限公司", "investmentRatio": "30%", "amount": "300万"})],
        };
        let nodes = dimension_to_asset_nodes("ENTID001", Some("测试科技有限公司"), CompanyDimension::Investments, &investments);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].kind, CompanyNodeKind::Enterprise);
        assert_eq!(nodes[0].name, "被投资企业有限公司");
        assert_eq!(nodes[0].role.as_deref(), Some("对外投资"));
        assert_eq!(nodes[0].properties["investment_ratio"], "30%");

        let risk = CompanyDimensionData {
            dimension: CompanyDimension::AbnormalOperation,
            entid: "ENTID001".into(),
            no_records: false,
            records: vec![json!({"reason": "未按时公示年报"})],
        };
        let nodes = dimension_to_asset_nodes("ENTID001", Some("测试科技有限公司"), CompanyDimension::AbnormalOperation, &risk);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].kind, CompanyNodeKind::Enterprise);
        assert_eq!(nodes[0].key, "ENTID001");
        assert_eq!(nodes[0].properties["record_count"], 1);
        assert_eq!(nodes[0].properties["records"][0]["reason"], "未按时公示年报");

        let empty = CompanyDimensionData {
            dimension: CompanyDimension::Dishonest,
            entid: "ENTID001".into(),
            no_records: true,
            records: vec![],
        };
        assert!(dimension_to_asset_nodes("ENTID001", None, CompanyDimension::Dishonest, &empty).is_empty());
    }

    #[test]
    fn extract_records_handles_nested_shapes() {
        assert_eq!(extract_records(&Value::Null).len(), 0);
        assert_eq!(extract_records(&json!({"list": [{"a": 1}, {"a": 2}]})).len(), 2);
        assert_eq!(extract_records(&json!({"data": {"records": [{"a": 1}]}})).len(), 1);
        let single = extract_records(&json!({"entName": "单条企业"}));
        assert_eq!(single.len(), 1);
        assert_eq!(single[0]["entName"], "单条企业");
    }

    #[test]
    fn asset_nodes_write_to_asset_store_with_owner_and_source() {
        let store = AssetStore::new(crate::assets::AssetStoreConfig::default());
        let hits = vec![CompanySearchHit {
            entid: "ENTID001".into(),
            name: "测试科技有限公司".into(),
            credit_code: Some("91310000TEST".into()),
            legal_person: Some("张三".into()),
            status: None,
        }];
        let nodes = search_hits_to_asset_nodes(&hits);
        let written = write_company_asset_nodes(&store, &nodes, Some("p1"), Some("s1"));
        assert_eq!(written, 2);
        let (page, total) = store.list(&crate::assets::AssetFilter {
            project_id: Some("p1".to_string()),
            session_id: Some("s1".to_string()),
            limit: 10,
            ..Default::default()
        });
        assert_eq!(total, 2);
        assert!(page.iter().any(|n| n.kind == AssetKind::Company && n.value == "ENTID001"));
        assert!(page.iter().any(|n| n.kind == AssetKind::Person && n.value == "张三"));
        assert!(
            page.iter()
                .all(|n| n.sources.iter().any(|s| s.source == AssetSource::CompanyInfo))
        );
    }

    #[tokio::test]
    async fn fetch_dimensions_stops_on_budget() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":[],"success":true}"#)).await;
        let client = client_for(&mock.base, Some(TEST_KEY))
            .with_budget(Arc::new(CompanyQueryBudget::new(1)));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let results = client
            .fetch_dimensions(
                &ctx,
                "ENTID001",
                &[CompanyDimension::BasicInfo, CompanyDimension::Shareholders],
            )
            .await;
        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_ok());
        assert!(matches!(results[1].1, Err(CompanyError::BudgetExhausted { .. })));
        assert_eq!(mock.request_count(), 1);
    }

    #[tokio::test]
    async fn consecutive_failure_counter_is_bounded() {
        // 仅用于确认多次连续错误不会触发 panic 或泄露凭证。
        let counter = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&counter);
        let mock = start_mock(move |_| {
            let n = c2.fetch_add(1, Ordering::SeqCst);
            MockReply::json(format!(
                r#"{{"code":9999,"msg":"额度已用完（第 {n} 次）","data":null,"success":false}}"#
            ))
        })
        .await;
        let client = client_for(&mock.base, Some(TEST_KEY));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        for _ in 0..3 {
            let err = client
                .fetch_dimension(&ctx, "ENTID001", CompanyDimension::BasicInfo)
                .await
                .unwrap_err();
            assert!(matches!(err, CompanyError::QuotaExhausted { .. }));
            assert!(!err.to_string().contains(TEST_KEY));
        }
        assert_eq!(counter.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn fresh_budget_resets_counter_for_each_tool_call() {
        let client = CompanyClient::new("https://example.test/prod-qbb-api", None::<String>);
        client.budget().try_consume().unwrap();
        client.budget().try_consume().unwrap();
        assert_eq!(client.budget().used(), 2);
        let fresh = client.fresh_budget();
        assert_eq!(fresh.budget().used(), 0, "new call starts from zero");
        assert_eq!(fresh.budget().limit(), COMPANY_MAX_QUERIES_PER_TASK);
        assert_eq!(fresh.budget().limit(), 50);
        fresh.budget().try_consume().unwrap();
        assert_eq!(fresh.budget().used(), 1);
        assert_eq!(client.budget().used(), 2, "original client budget is untouched");
        // Custom limits carry over to a fresh per-call counter.
        let custom = CompanyClient::new("https://example.test/prod-qbb-api", None::<String>)
            .with_budget(Arc::new(CompanyQueryBudget::new(3)));
        let fresh_custom = custom.fresh_budget();
        assert_eq!(fresh_custom.budget().limit(), 3);
        assert_eq!(fresh_custom.budget().used(), 0);
    }

    #[tokio::test]
    async fn saved_fengniao_key_takes_priority_over_env_fallback() {
        // Pure priority rules: saved config wins; empty/placeholder falls back to env.
        assert_eq!(
            pick_configured_key(
                Some("PLACEHOLDER_SAVED_FN_KEY".into()),
                Some("PLACEHOLDER_ENV_FN_KEY".into())
            )
            .as_deref(),
            Some("PLACEHOLDER_SAVED_FN_KEY")
        );
        assert_eq!(
            pick_configured_key(None, Some("  PLACEHOLDER_ENV_FN_KEY  ".into())).as_deref(),
            Some("PLACEHOLDER_ENV_FN_KEY")
        );
        assert_eq!(
            pick_configured_key(Some("   ".into()), Some(String::new())),
            None
        );
        // Settings file saved value is read from `<OXSY_HOME>/settings.json`.
        let _home = crate::config::test_support::IsolatedOxsyHome::new("company-key-settings").await;
        let home = crate::config::oxsy_home_dir().expect("isolated OXSY_HOME");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("settings.json"),
            r#"{"fengniao_key":"PLACEHOLDER_SETTINGS_FN_KEY"}"#,
        )
        .unwrap();
        assert_eq!(
            api_key_from_settings().as_deref(),
            Some("PLACEHOLDER_SETTINGS_FN_KEY")
        );
    }
}
