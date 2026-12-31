//! 测绘平台域名查询适配器（FOFA、360 Quake、鹰图（Hunter）、Shodan）。
//!
//! 统一接口见 [`CeSource`]；按施工方案要求：
//! - 只用来查询域名（证书/标题/主机名中包含目标域名的站点），不查询也不保存端口信息；
//! - 每个平台一个适配器，统一实现同一个查询接口；
//! - API Key 从本机用户配置 `~/.0xsy/settings.json` 读取（字段名 `fofa_key`、`quake_key`、
//!   `yingtu_key`、`shodan_key`），Key 不会出现在日志、错误信息和模型可见输出中；
//! - Key 每次查询/状态检查时按需重新读取（用户配置、项目本地配置、环境变量合并规则与
//!   [`Config::load`] 一致），修改配置后立即生效，无需重启；读取失败时沿用上一次成功读取的
//!   值并在结果/错误中说明；
//! - 单次任务最多 [`CE_MAX_QUERIES_PER_TASK`] 次查询，超过后返回
//!   [`CeError::BudgetExhausted`]，调用方应停止并提示需要用户确认；
//! - 未配置 Key 的平台不会发出任何请求（[`CeRegistry`] 在消耗预算与发请求前先检查配置）。

pub mod config_source;
pub mod fofa;
pub mod quake;
pub mod shodan;
#[cfg(test)]
pub(crate) mod test_support;
pub mod transport;
pub mod yingtu;

pub use config_source::{CeSettingsSource, KeyLookup};

use crate::assets::{
    AssetSource, DomainCandidate, DomainSource, DomainSourceContext, register_domain_source,
};
use crate::browser::policy::BrowserPolicyConfig;
use crate::config::Config;
use crate::scope::ScopePolicy;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, json};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 单次任务允许的测绘平台查询次数上限（默认值，可按需调整）。
pub const CE_MAX_QUERIES_PER_TASK: usize = 100;

/// 测绘平台标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CePlatform {
    Fofa,
    Quake,
    Yingtu,
    Shodan,
}

impl CePlatform {
    /// 全部平台，按固定顺序。
    pub const ALL: [CePlatform; 4] = [
        CePlatform::Fofa,
        CePlatform::Quake,
        CePlatform::Yingtu,
        CePlatform::Shodan,
    ];

    /// 平台内部标识。
    pub fn id(self) -> &'static str {
        match self {
            CePlatform::Fofa => "fofa",
            CePlatform::Quake => "quake",
            CePlatform::Yingtu => "yingtu",
            CePlatform::Shodan => "shodan",
        }
    }

    /// 展示名称。
    pub fn display_name(self) -> &'static str {
        match self {
            CePlatform::Fofa => "FOFA",
            CePlatform::Quake => "360 Quake",
            CePlatform::Yingtu => "鹰图（Hunter）",
            CePlatform::Shodan => "Shodan",
        }
    }

    /// `settings.json` 中对应的字段名。
    pub fn key_setting(self) -> &'static str {
        match self {
            CePlatform::Fofa => "fofa_key",
            CePlatform::Quake => "quake_key",
            CePlatform::Yingtu => "yingtu_key",
            CePlatform::Shodan => "shodan_key",
        }
    }
}

/// 凭证包装：`Debug` 输出固定为脱敏文本，避免意外写日志时泄露。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretString(String);

impl SecretString {
    /// 空字符串/纯空白视为未配置。
    pub(crate) fn new(raw: impl Into<String>) -> Option<Self> {
        let raw = raw.into();
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| Self(trimmed.to_string()))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

/// 从解析后的 [`Config`] 读取某平台 Key（只从 settings 配置层；空值视为未配置）。
pub fn configured_key(cfg: &Config, platform: CePlatform) -> Option<String> {
    let raw = match platform {
        CePlatform::Fofa => cfg.fofa_key.as_deref(),
        CePlatform::Quake => cfg.quake_key.as_deref(),
        CePlatform::Yingtu => cfg.yingtu_key.as_deref(),
        CePlatform::Shodan => cfg.shodan_key.as_deref(),
    }?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// 一条测绘平台域名结果。只包含域名相关字段，不包含端口信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeDomainHit {
    /// 规范化后的域名/主机名（小写、无端口、无尾点）。
    pub domain: String,
    /// 关联 IP（辅助线索，不含端口）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// 页面标题等辅助线索。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// 来源平台。
    pub platform: CePlatform,
    /// 配置读取失败但沿用了上一次成功读取的 Key 时的说明（不含任何 Key）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_warning: Option<String>,
}

impl CeDomainHit {
    pub fn new(platform: CePlatform, domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            ip: None,
            title: None,
            platform,
            config_warning: None,
        }
    }
}

/// 单次查询所需的出网上下文（URL/SSRF 策略 + 项目授权范围）。
#[derive(Clone, Copy)]
pub struct CeQueryContext<'a> {
    pub policy: &'a BrowserPolicyConfig,
    pub scope: Option<&'a ScopePolicy>,
}

impl<'a> CeQueryContext<'a> {
    pub fn new(policy: &'a BrowserPolicyConfig, scope: Option<&'a ScopePolicy>) -> Self {
        Self { policy, scope }
    }
}

/// 适配器当前的配置状态：是否可用 + 配置读取失败说明（每次调用重新读取配置）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeSourceConfigStatus {
    pub configured: bool,
    pub config_error: Option<String>,
}

/// 测绘平台适配器统一查询接口。
#[async_trait]
pub trait CeSource: Send + Sync {
    /// 平台标识。
    fn platform(&self) -> CePlatform;

    /// 是否已配置 API Key（未配置时不会发出请求）。每次调用重新读取配置。
    fn is_configured(&self) -> bool;

    /// 配置状态（已配置 + 配置读取失败说明）。默认实现仅调用 [`CeSource::is_configured`]；
    /// 动态适配器会覆盖它以一次读取同时返回状态与说明。
    fn config_status(&self) -> CeSourceConfigStatus {
        CeSourceConfigStatus { configured: self.is_configured(), config_error: None }
    }

    /// 配置读取失败说明（每次调用重新读取配置）。
    fn config_error(&self) -> Option<String> {
        self.config_status().config_error
    }

    /// 查询域名相关结果。`target` 是待查询的目标域名（可以是授权范围外的域名，
    /// 因为查询的是第三方公开数据）。只返回域名相关字段，不返回端口信息。
    async fn query_domain(
        &self,
        target: &str,
        ctx: &CeQueryContext<'_>,
    ) -> Result<Vec<CeDomainHit>, CeError>;
}

/// 测绘平台查询错误。所有消息均不含凭证。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CeError {
    /// 未配置 API Key，查询入口不可用。
    NotConfigured { platform: CePlatform },
    /// 配置读取失败且没有可沿用的历史 Key（说明中不含任何凭证）。
    ConfigLoad { platform: CePlatform, message: String },
    /// 目标域名字符串不合法（防止查询语法注入）。
    InvalidTarget(String),
    /// 单次任务查询次数已达上限，需要用户确认后才能继续。
    BudgetExhausted { used: usize, limit: usize },
    /// 平台返回配额已用完（例如 FOFA 响应出现「已用完」），必须立即停止查询。
    QuotaExhausted { platform: CePlatform, message: String },
    /// 传输/HTTP 层失败（主备地址都失败时汇总）。
    Http { platform: CePlatform, message: String },
    /// 平台业务错误。
    Api { platform: CePlatform, message: String },
    /// 响应解析失败。
    Parse { platform: CePlatform, message: String },
}

impl CeError {
    /// 是否必须停止当前任务（配额用完或达到自设上限）。
    pub fn stops_task(&self) -> bool {
        matches!(
            self,
            CeError::BudgetExhausted { .. } | CeError::QuotaExhausted { .. }
        )
    }

    /// 是否需要向用户确认后才能继续查询。
    pub fn needs_user_confirmation(&self) -> bool {
        matches!(self, CeError::BudgetExhausted { .. })
    }
}

impl fmt::Display for CeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CeError::NotConfigured { platform } => write!(
                f,
                "测绘平台 {} 未配置 API Key（在 ~/.0xsy/settings.json 中设置 {}）；查询入口不可用",
                platform.display_name(),
                platform.key_setting()
            ),
            CeError::ConfigLoad { platform, message } => {
                write!(f, "测绘平台 {}：{message}", platform.display_name())
            }
            CeError::InvalidTarget(reason) => write!(f, "目标域名不合法：{reason}"),
            CeError::BudgetExhausted { used, limit } => write!(
                f,
                "已完成 {used} 次测绘平台查询，达到单次任务上限 {limit} 次，已停止查询；继续查询需要用户确认"
            ),
            CeError::QuotaExhausted { platform, message } => write!(
                f,
                "测绘平台 {} 提示配额已用完，已停止查询，请用户确认后再继续：{message}",
                platform.display_name()
            ),
            CeError::Http { platform, message } => {
                write!(f, "测绘平台 {} 请求失败：{message}", platform.display_name())
            }
            CeError::Api { platform, message } => {
                write!(f, "测绘平台 {} 返回错误：{message}", platform.display_name())
            }
            CeError::Parse { platform, message } => {
                write!(f, "测绘平台 {} 响应解析失败：{message}", platform.display_name())
            }
        }
    }
}

impl std::error::Error for CeError {}

/// 单次任务的测绘平台查询预算（线程安全）。
#[derive(Debug)]
pub struct CeQueryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl CeQueryBudget {
    pub fn new(limit: usize) -> Self {
        Self { limit, used: AtomicUsize::new(0) }
    }

    /// 默认单次任务预算（100 次）。
    pub fn per_task() -> Self {
        Self::new(CE_MAX_QUERIES_PER_TASK)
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

    /// 占用一次查询额度；超过上限时返回 [`CeError::BudgetExhausted`]（不增加计数）。
    pub fn try_consume(&self) -> Result<(), CeError> {
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current < self.limit).then_some(current + 1)
            })
            .map(|_| ())
            .map_err(|_| CeError::BudgetExhausted { used: self.used(), limit: self.limit })
    }
}

/// 平台配置状态（只表示是否已配置与配置读取失败说明，不含 Key 内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CePlatformStatus {
    pub platform: CePlatform,
    pub id: String,
    pub display_name: String,
    pub configured: bool,
    /// 配置读取失败时的说明（沿用上一次成功读取的值时也会给出）；成功时为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_error: Option<String>,
}

/// 测绘平台适配器注册表。
pub struct CeRegistry {
    sources: Vec<Arc<dyn CeSource>>,
}

impl CeRegistry {
    /// 按 [`Config`] 中的 `fofa_key` / `quake_key` / `yingtu_key` / `shodan_key` 创建四个适配器。
    ///
    /// 注意：这是静态快照构造（测试/嵌入使用），不会随配置文件变化。生产路径请使用
    /// [`CeRegistry::from_settings`] / [`CeRegistry::from_cwd`] / [`CeRegistry::from_env`]，
    /// 它们在每次查询和状态检查时重新读取配置。
    pub fn from_config(cfg: &Config) -> Self {
        let sources: Vec<Arc<dyn CeSource>> = vec![
            Arc::new(fofa::FofaSource::new(configured_key(cfg, CePlatform::Fofa))),
            Arc::new(quake::QuakeSource::new(configured_key(cfg, CePlatform::Quake))),
            Arc::new(yingtu::YingtuSource::new(configured_key(cfg, CePlatform::Yingtu))),
            Arc::new(shodan::ShodanSource::new(configured_key(cfg, CePlatform::Shodan))),
        ];
        Self { sources }
    }

    /// 创建动态注册表：四个适配器共享同一 [`CeSettingsSource`]，每次查询和状态检查都按需
    /// 重新读取当前配置（修改/新增/删除 Key 后立即生效，无需重启）。
    pub fn from_settings(settings: Arc<CeSettingsSource>) -> Self {
        let sources: Vec<Arc<dyn CeSource>> = vec![
            Arc::new(fofa::FofaSource::from_settings(Arc::clone(&settings))),
            Arc::new(quake::QuakeSource::from_settings(Arc::clone(&settings))),
            Arc::new(yingtu::YingtuSource::from_settings(Arc::clone(&settings))),
            Arc::new(shodan::ShodanSource::from_settings(settings)),
        ];
        Self { sources }
    }

    /// 以 `cwd` 为项目配置目录创建动态注册表。
    pub fn from_cwd(cwd: impl Into<std::path::PathBuf>) -> Self {
        Self::from_settings(Arc::new(CeSettingsSource::new(cwd)))
    }

    /// 以当前工作目录创建动态注册表。
    pub fn from_env() -> Self {
        Self::from_settings(Arc::new(CeSettingsSource::from_env()))
    }

    /// 使用外部提供的适配器创建注册表（测试或自定义平台配置）。
    pub fn from_sources(sources: Vec<Arc<dyn CeSource>>) -> Self {
        Self { sources }
    }

    pub fn sources(&self) -> &[Arc<dyn CeSource>] {
        &self.sources
    }

    pub fn source(&self, platform: CePlatform) -> Option<Arc<dyn CeSource>> {
        self.sources.iter().find(|s| s.platform() == platform).cloned()
    }

    /// 全部平台（含未配置）的状态，用于界面显示「已配置 / 未配置」。
    /// 每次调用都会重新读取当前配置来源。
    pub fn status(&self) -> Vec<CePlatformStatus> {
        CePlatform::ALL
            .into_iter()
            .map(|platform| {
                let (configured, config_error) = match self
                    .sources
                    .iter()
                    .find(|s| s.platform() == platform)
                {
                    Some(source) => {
                        let status = source.config_status();
                        (status.configured, status.config_error)
                    }
                    None => (false, None),
                };
                CePlatformStatus {
                    platform,
                    id: platform.id().to_string(),
                    display_name: platform.display_name().to_string(),
                    configured,
                    config_error,
                }
            })
            .collect()
    }

    /// 已配置 Key 的平台列表（每次调用重新读取当前配置）。
    pub fn configured_platforms(&self) -> Vec<CePlatform> {
        self.status()
            .into_iter()
            .filter(|status| status.configured)
            .map(|status| status.platform)
            .collect()
    }

    /// 查询单个平台。未配置时直接返回 [`CeError::NotConfigured`]（配置读取失败时返回
    /// [`CeError::ConfigLoad`]），不消耗预算也不发请求。
    pub async fn query_domain(
        &self,
        platform: CePlatform,
        target: &str,
        ctx: &CeQueryContext<'_>,
        budget: &CeQueryBudget,
    ) -> Result<Vec<CeDomainHit>, CeError> {
        let Some(source) = self.source(platform) else {
            return Err(CeError::NotConfigured { platform });
        };
        let status = source.config_status();
        if !status.configured {
            return Err(match status.config_error {
                Some(message) => CeError::ConfigLoad { platform, message },
                None => CeError::NotConfigured { platform },
            });
        }
        budget.try_consume()?;
        source.query_domain(target, ctx).await
    }

    /// 依次查询全部已配置的平台。未配置的平台跳过（不发请求、不消耗预算）。
    /// 达到预算上限或某平台配额用完时立即停止，并把该错误作为最后一项返回。
    /// 配置读取失败且没有可用历史 Key 时返回错误说明。
    pub async fn query_domain_all(
        &self,
        target: &str,
        ctx: &CeQueryContext<'_>,
        budget: &CeQueryBudget,
    ) -> Vec<(CePlatform, Result<Vec<CeDomainHit>, CeError>)> {
        let mut results = Vec::new();
        for platform in CePlatform::ALL {
            let Some(source) = self.source(platform) else { continue };
            let status = source.config_status();
            if !status.configured {
                if let Some(message) = status.config_error {
                    results.push((platform, Err(CeError::ConfigLoad { platform, message })));
                    break;
                }
                continue;
            }
            if let Err(err) = budget.try_consume() {
                results.push((platform, Err(err)));
                break;
            }
            let outcome = source.query_domain(target, ctx).await;
            let stop = outcome.as_ref().err().is_some_and(CeError::stops_task);
            results.push((platform, outcome));
            if stop {
                break;
            }
        }
        results
    }
}

impl fmt::Debug for CeRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CeRegistry")
            .field("platforms", &self.sources.iter().map(|s| s.platform()).collect::<Vec<_>>())
            .finish()
    }
}

/// 校验并规范化待查询的目标域名。拒绝引号、空白、查询操作符等可能造成查询语法注入的字符。
pub fn normalize_target_domain(raw: &str) -> Result<String, CeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CeError::InvalidTarget("域名不能为空".to_string()));
    }
    let lower = trimmed.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 {
        return Err(CeError::InvalidTarget(format!("域名长度不合法：`{trimmed}`")));
    }
    if lower.contains("..") || lower.starts_with('.') || lower.starts_with('-') || lower.ends_with('-') {
        return Err(CeError::InvalidTarget(format!("域名格式不合法：`{trimmed}`")));
    }
    let valid = lower.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') || (!c.is_ascii() && !c.is_control())
    });
    if !valid {
        return Err(CeError::InvalidTarget(format!("域名包含不支持查询的字符：`{trimmed}`")));
    }
    Ok(lower)
}

/// 把结果中的主机名/URL 规范化为小写域名（去掉协议、路径、端口、通配符前缀与尾点）。
/// IP 字面量、含空白的字符串或明显无效的值返回 `None`。
pub fn normalize_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        let url = url::Url::parse(trimmed).ok()?;
        url.host_str()?.to_string()
    } else {
        // 去掉路径 / 查询 / 用户信息 / 端口（保持 IPv6 字面量原样，稍后按 IP 过滤）。
        let no_path = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
        let no_user = no_path.rsplit('@').next().unwrap_or(no_path);
        if no_user.starts_with('[') {
            no_user.to_string()
        } else if let Some((host, port)) = no_user.rsplit_once(':')
            && !host.contains(':')
            && port.chars().all(|c| c.is_ascii_digit())
        {
            host.to_string()
        } else {
            no_user.to_string()
        }
    };
    let host = candidate
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !host.contains('.')
        || host.starts_with('.')
        || host.contains("..")
        || host.split('.').any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    let valid = host.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') || (!c.is_ascii() && !c.is_control())
    });
    valid.then_some(host)
}

/// 只接受合法的 IP 字符串（不含端口）；用于结果里的 IP 辅助字段。
pub fn normalize_ip(raw: &str) -> Option<String> {
    raw.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// 把配置读取失败提示附加到查询结果（不含 Key）。
pub(crate) fn attach_config_warning(hits: &mut [CeDomainHit], warning: &Option<String>) {
    if let Some(warning) = warning {
        for hit in hits {
            hit.config_warning = Some(warning.clone());
        }
    }
}

/// 把配置读取失败提示附加到错误消息，并再次确保凭证被抹除。
pub(crate) fn with_config_warning(
    message: String,
    warning: &Option<String>,
    secrets: &[String],
) -> String {
    let combined = match warning {
        Some(warning) => format!("{message}；{warning}"),
        None => message,
    };
    transport::scrub_text(&combined, secrets)
}

/// 把配置读取失败提示附加到 [`CeError`] 的消息中。
pub(crate) fn add_config_warning_to_error(
    err: CeError,
    warning: &Option<String>,
    secrets: &[String],
) -> CeError {
    if warning.is_none() {
        return err;
    }
    match err {
        CeError::InvalidTarget(message) => {
            CeError::InvalidTarget(with_config_warning(message, warning, secrets))
        }
        CeError::QuotaExhausted { platform, message } => CeError::QuotaExhausted {
            platform,
            message: with_config_warning(message, warning, secrets),
        },
        CeError::Http { platform, message } => CeError::Http {
            platform,
            message: with_config_warning(message, warning, secrets),
        },
        CeError::Api { platform, message } => CeError::Api {
            platform,
            message: with_config_warning(message, warning, secrets),
        },
        CeError::Parse { platform, message } => CeError::Parse {
            platform,
            message: with_config_warning(message, warning, secrets),
        },
        other => other,
    }
}

/// 把适配器返回的域名结果转换为资产数据层的域名候选（来源 = 测绘平台）。
fn hits_to_candidates(platform: CePlatform, hits: Vec<CeDomainHit>) -> Vec<DomainCandidate> {
    hits.into_iter()
        .map(|hit| {
            let mut attributes = Map::new();
            attributes.insert("platform".to_string(), json!(platform.id()));
            if let Some(title) = hit.title.as_deref() {
                attributes.insert("title".to_string(), json!(title));
            }
            if let Some(warning) = hit.config_warning.as_deref() {
                attributes.insert("config_warning".to_string(), json!(warning));
            }
            let mut candidate = DomainCandidate::new(hit.domain, AssetSource::MappingPlatform)
                .with_detail(platform.id())
                .with_summary(format!("{} 域名查询", platform.display_name()));
            candidate.attributes = attributes;
            if let Some(ip) = hit.ip {
                candidate.resolved_ips.push(ip);
            }
            candidate
        })
        .collect()
}

/// 把单个测绘平台适配器包装为资产数据层的 [`DomainSource`]。
///
/// - 未配置 Key 时 `configured()` 返回 `false`，核心采集流程会直接跳过、不发出请求；
/// - `collect()` 在发请求前通过 `ctx.try_consume_query()` 消耗单次任务查询预算（默认 100 次），
///   预算用完后返回需要用户确认的错误，不再发出请求；
/// - 出网走适配器内部的政策校验（项目范围 + URL/SSRF 策略），并遵守 `ctx.rate_limiter` 限速。
pub struct CeDomainSource {
    source: Arc<dyn CeSource>,
    platform: CePlatform,
}

impl CeDomainSource {
    pub fn new(source: Arc<dyn CeSource>) -> Self {
        let platform = source.platform();
        Self { source, platform }
    }

    pub fn platform(&self) -> CePlatform {
        self.platform
    }

    pub fn inner(&self) -> Arc<dyn CeSource> {
        Arc::clone(&self.source)
    }
}

impl fmt::Debug for CeDomainSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CeDomainSource")
            .field("platform", &self.platform.id())
            .field("configured", &self.source.is_configured())
            .finish()
    }
}

#[async_trait]
impl DomainSource for CeDomainSource {
    fn id(&self) -> &str {
        self.platform.id()
    }

    fn label(&self) -> &str {
        self.platform.display_name()
    }

    fn configured(&self) -> bool {
        self.source.config_status().configured
    }

    async fn collect(&self, ctx: &DomainSourceContext) -> Result<Vec<DomainCandidate>, String> {
        let status = self.source.config_status();
        if !status.configured {
            if let Some(message) = status.config_error {
                return Err(format!(
                    "测绘平台 {}：{message}",
                    self.platform.display_name()
                ));
            }
            return Ok(Vec::new());
        }
        if ctx
            .cancel_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Ok(Vec::new());
        }
        if !ctx.try_consume_query() {
            return Err(format!(
                "测绘平台 {} 达到单次任务查询上限，已停止查询；继续查询需要用户确认",
                self.platform.display_name()
            ));
        }
        let query_ctx = CeQueryContext::new(&ctx.policy, ctx.scope.as_deref());
        let outcome = super::cancel::race(
            ctx.cancel_flag.as_ref(),
            async {
                ctx.rate_limiter
                    .acquire(&format!("ce:{}", self.platform.id()))
                    .await;
                self.source.query_domain(&ctx.target_domain, &query_ctx).await
            },
        )
        .await;
        match outcome {
            Ok(Ok(hits)) => Ok(hits_to_candidates(self.platform, hits)),
            Ok(Err(err)) => Err(err.to_string()),
            Err(_) => Ok(Vec::new()),
        }
    }
}

/// 按 [`Config`] 中的四个 Key 构造四个测绘平台 [`DomainSource`]（顺序固定：
/// FOFA、360 Quake、鹰图（Hunter）、Shodan）。这是静态快照构造（测试/嵌入使用），不会随配置文件变化；
/// 生产路径请用 [`ce_domain_sources_from_settings`]。未配置 Key 的适配器也会返回，但
/// `configured()` 为 `false`，核心采集流程会跳过且不发请求。
pub fn ce_domain_sources_from_config(cfg: &Config) -> Vec<Arc<dyn DomainSource>> {
    vec![
        Arc::new(CeDomainSource::new(Arc::new(fofa::FofaSource::new(
            configured_key(cfg, CePlatform::Fofa),
        )))),
        Arc::new(CeDomainSource::new(Arc::new(quake::QuakeSource::new(
            configured_key(cfg, CePlatform::Quake),
        )))),
        Arc::new(CeDomainSource::new(Arc::new(yingtu::YingtuSource::new(
            configured_key(cfg, CePlatform::Yingtu),
        )))),
        Arc::new(CeDomainSource::new(Arc::new(shodan::ShodanSource::new(
            configured_key(cfg, CePlatform::Shodan),
        )))),
    ]
}

/// 构造四个动态测绘平台 [`DomainSource`]：每次查询/状态检查都重新读取当前配置
/// （修改、新增、删除 Key 后立即生效，无需重启）。
pub fn ce_domain_sources_from_settings(
    settings: Arc<CeSettingsSource>,
) -> Vec<Arc<dyn DomainSource>> {
    vec![
        Arc::new(CeDomainSource::new(Arc::new(
            fofa::FofaSource::from_settings(Arc::clone(&settings)),
        ))),
        Arc::new(CeDomainSource::new(Arc::new(
            quake::QuakeSource::from_settings(Arc::clone(&settings)),
        ))),
        Arc::new(CeDomainSource::new(Arc::new(
            yingtu::YingtuSource::from_settings(Arc::clone(&settings)),
        ))),
        Arc::new(CeDomainSource::new(Arc::new(
            shodan::ShodanSource::from_settings(settings),
        ))),
    ]
}

/// 把四个测绘平台适配器注册为资产数据层的域名来源（静态 `Config` 快照版本）。
///
/// 核心层 `src/assets/mod.rs` 的 `register_external_domain_sources_once()` 调用
/// [`register_ce_domain_sources_from_env`] 即可完成动态注册。重复注册同 id 时返回错误。
pub fn register_ce_domain_sources(cfg: &Config) -> Result<(), String> {
    for source in ce_domain_sources_from_config(cfg) {
        register_domain_source(source)?;
    }
    Ok(())
}

/// 按动态配置来源注册四个测绘平台适配器（每次查询/状态检查重新读取配置）。
pub fn register_ce_domain_sources_with_settings(
    settings: Arc<CeSettingsSource>,
) -> Result<(), String> {
    for source in ce_domain_sources_from_settings(settings) {
        register_domain_source(source)?;
    }
    Ok(())
}

/// 注册四个动态测绘平台适配器：读取当前工作目录的项目配置 + 用户配置 + 环境变量，并在每次
/// 查询与状态检查时重新读取（修改 Key 后立即生效，无需重启）。
pub fn register_ce_domain_sources_from_env() -> Result<(), String> {
    register_ce_domain_sources_with_settings(Arc::new(CeSettingsSource::from_env()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_metadata() {
        assert_eq!(CePlatform::ALL.len(), 4);
        assert_eq!(CePlatform::Fofa.id(), "fofa");
        assert_eq!(CePlatform::Fofa.key_setting(), "fofa_key");
        assert_eq!(CePlatform::Quake.key_setting(), "quake_key");
        assert_eq!(CePlatform::Yingtu.key_setting(), "yingtu_key");
        assert_eq!(CePlatform::Yingtu.display_name(), "鹰图（Hunter）");
        assert_eq!(CePlatform::Shodan.key_setting(), "shodan_key");
    }

    #[test]
    fn trusted_host_lists_cover_official_platform_hosts() {
        let narrow = ScopePolicy { domains: vec!["authorized.example".into()], ..ScopePolicy::default() };
        for (url, trusted) in [
            ("https://fofoapi.com/api/v1/search/all?key=PLACEHOLDER", fofa::FOFA_TRUSTED_HOSTS),
            ("https://quake.360.net/api/v3/search/quake_service", quake::QUAKE_TRUSTED_HOSTS),
            ("https://hunter.qianxin.com/openApi/search?api-key=PLACEHOLDER", yingtu::YINGTU_TRUSTED_HOSTS),
            ("https://api.shodan.io/dns/domain/example.com?key=PLACEHOLDER", shodan::SHODAN_TRUSTED_HOSTS),
        ] {
            assert!(transport::check_scope(url, &narrow, trusted).is_ok(), "{url}");
            assert!(transport::check_scope(url, &narrow, &[]).is_err(), "{url}");
        }
        assert!(fofa::FOFA_TRUSTED_HOSTS.contains(&"fofoapi.com"));
        assert!(fofa::FOFA_TRUSTED_HOSTS.contains(&"107.173.248.139"));
        assert_eq!(quake::QUAKE_TRUSTED_HOSTS, &["quake.360.net"]);
        assert_eq!(yingtu::YINGTU_TRUSTED_HOSTS, &["hunter.qianxin.com"]);
        assert_eq!(shodan::SHODAN_TRUSTED_HOSTS, &["api.shodan.io"]);
        assert!(transport::check_scope(
            "https://evil.example/search?key=PLACEHOLDER",
            &narrow,
            fofa::FOFA_TRUSTED_HOSTS
        )
        .is_err());
    }

    #[test]
    fn secret_string_debug_is_redacted() {
        let secret = SecretString::new("PLACEHOLDER_SECRET_VALUE").unwrap();
        assert_eq!(format!("{secret:?}"), "\"<redacted>\"");
        assert!(!format!("{secret:?}").contains("PLACEHOLDER"));
        assert!(SecretString::new("   ").is_none());
        assert!(SecretString::new("").is_none());
    }

    #[test]
    fn normalize_target_rejects_query_injection() {
        assert_eq!(normalize_target_domain("Example.COM.").unwrap(), "example.com");
        assert_eq!(normalize_target_domain("*.example.com").unwrap(), "example.com");
        for bad in ["", "exa mple.com", "example.com\" || title=\"x", "example.com);drop", "a..b.com"] {
            assert!(normalize_target_domain(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn normalize_hostname_strips_scheme_port_and_path() {
        assert_eq!(normalize_hostname("https://Sub.Example.com:8443/a?b=1").as_deref(), Some("sub.example.com"));
        assert_eq!(normalize_hostname("sub.example.com:443").as_deref(), Some("sub.example.com"));
        assert_eq!(normalize_hostname("*.sub.example.com.").as_deref(), Some("sub.example.com"));
        assert_eq!(normalize_hostname("user@sub.example.com").as_deref(), Some("sub.example.com"));
        assert_eq!(normalize_hostname("1.2.3.4:8080"), None);
        assert_eq!(normalize_hostname("[2001:db8::1]:443"), None);
        assert_eq!(normalize_hostname("not a host"), None);
        assert_eq!(normalize_hostname("localhost"), None);
    }

    #[test]
    fn budget_stops_at_limit() {
        let budget = CeQueryBudget::new(2);
        assert!(budget.try_consume().is_ok());
        assert!(budget.try_consume().is_ok());
        let err = budget.try_consume().unwrap_err();
        assert!(matches!(err, CeError::BudgetExhausted { used: 2, limit: 2 }));
        assert!(err.needs_user_confirmation());
        assert!(err.stops_task());
        assert!(err.to_string().contains("用户确认"));
        assert_eq!(budget.used(), 2);
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn config_reads_ce_keys_from_settings_layers() {
        use crate::config::{Config, FileSettings};
        let user = FileSettings {
            fofa_key: Some("  PLACEHOLDER_USER_FOFA_KEY  ".into()),
            shodan_key: Some("   ".into()),
            ..Default::default()
        };
        let project = FileSettings {
            quake_key: Some("PLACEHOLDER_PROJECT_QUAKE_KEY".into()),
            ..Default::default()
        };
        let cfg = Config::resolve(
            std::path::Path::new("."),
            Some(&user),
            Some(&project),
            |_| None,
        )
        .unwrap();
        assert_eq!(cfg.fofa_key.as_deref(), Some("PLACEHOLDER_USER_FOFA_KEY"));
        assert_eq!(cfg.quake_key.as_deref(), Some("PLACEHOLDER_PROJECT_QUAKE_KEY"));
        assert_eq!(cfg.yingtu_key, None);
        assert_eq!(cfg.shodan_key, None);
        assert_eq!(
            configured_key(&cfg, CePlatform::Fofa).as_deref(),
            Some("PLACEHOLDER_USER_FOFA_KEY")
        );
        assert_eq!(configured_key(&cfg, CePlatform::Yingtu), None);
    }

    #[test]
    fn config_built_sources_mark_unconfigured_without_keys() {
        let cfg = Config::default();
        let sources = ce_domain_sources_from_config(&cfg);
        let ids: Vec<String> = sources.iter().map(|s| s.id().to_string()).collect();
        assert_eq!(ids, vec!["fofa", "quake", "yingtu", "shodan"]);
        assert!(sources.iter().all(|s| !s.configured()));
    }

    #[tokio::test]
    async fn domain_source_wrapper_consumes_budget_and_maps_candidates() {
        use crate::assets::{
            AssetSource, AssetStore, AssetStoreConfig, DomainCollectOptions, RateLimiter,
            DomainSourceContext,
        };
        use crate::assets::ce_sources::test_support::{local_policy, start_mock, MockReply};
        use std::sync::atomic::AtomicUsize;

        let mock = start_mock(|_| {
            MockReply::json(
                r#"{"error":false,"results":[["https://api.example.com:8443","93.184.216.34","8443","API","example.com"]]}"#,
            )
        })
        .await;
        let fofa = Arc::new(fofa::FofaSource::with_endpoints(
            Some("PLACEHOLDER_WRAPPER_KEY".into()),
            mock.base.clone(),
            mock.base.clone(),
        ));
        let source = CeDomainSource::new(fofa);
        assert_eq!(source.id(), "fofa");
        assert!(source.configured());

        let mut ctx = DomainSourceContext {
            target_domain: "example.com".into(),
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: None,
            policy: local_policy(),
            traffic: None,
            assets: Arc::new(AssetStore::new(AssetStoreConfig::default())),
            options: DomainCollectOptions::default(),
            rate_limiter: Arc::new(RateLimiter::new(1000.0)),
            query_budget: Arc::new(AtomicUsize::new(1)),
            cancel_flag: None,
        };
        let candidates = source.collect(&ctx).await.unwrap();
        assert!(candidates.iter().any(|c| c.domain == "api.example.com"));
        let cand = candidates.iter().find(|c| c.domain == "api.example.com").unwrap();
        assert_eq!(cand.source, AssetSource::MappingPlatform);
        assert_eq!(cand.detail.as_deref(), Some("fofa"));
        assert_eq!(cand.attributes.get("platform").and_then(|v| v.as_str()), Some("fofa"));
        assert_eq!(ctx.query_budget.load(Ordering::SeqCst), 0);
        assert_eq!(mock.request_count(), 1);

        // 预算耗尽后不再发请求，并返回需要用户确认的提示。
        let err = source.collect(&ctx).await.unwrap_err();
        assert!(err.contains("用户确认"), "{err}");
        assert_eq!(mock.request_count(), 1);

        // 未配置的适配器 configured() 为 false，collect 不发请求。
        ctx.query_budget = Arc::new(AtomicUsize::new(5));
        let unconfigured = CeDomainSource::new(Arc::new(fofa::FofaSource::with_endpoints(
            None,
            mock.base.clone(),
            mock.base.clone(),
        )));
        assert!(!unconfigured.configured());
        let out = unconfigured.collect(&ctx).await.unwrap();
        assert!(out.is_empty());
        assert_eq!(mock.request_count(), 1);
        assert_eq!(ctx.query_budget.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn settings_statuses_and_registry_status_reread_configuration() {
        use crate::agents::testing::TempDir;
        use crate::assets::ce_sources::test_support::{
            settings_json_with_key, write_settings_file,
        };
        use std::collections::HashMap;

        let dir = TempDir::new("ce-status-hot");
        let user_path = dir.path().join("user-settings.json");
        let project_path = dir.path().join("project-settings.json");
        write_settings_file(
            &user_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_USER_FOFA"),
        );
        write_settings_file(
            &project_path,
            &settings_json_with_key("quake_key", "PLACEHOLDER_PROJECT_QUAKE"),
        );
        let settings = Arc::new(
            CeSettingsSource::new(dir.path())
                .with_user_settings_path(&user_path)
                .with_project_settings_path(&project_path)
                .with_env_map(HashMap::new()),
        );
        let registry = CeRegistry::from_settings(Arc::clone(&settings));

        let statuses = settings.statuses();
        assert!(statuses.iter().find(|s| s.platform == CePlatform::Fofa).unwrap().configured);
        assert!(statuses.iter().find(|s| s.platform == CePlatform::Quake).unwrap().configured);
        assert!(!statuses.iter().find(|s| s.platform == CePlatform::Yingtu).unwrap().configured);
        assert!(statuses.iter().all(|s| s.config_error.is_none()));
        assert_eq!(
            registry.configured_platforms(),
            vec![CePlatform::Fofa, CePlatform::Quake]
        );

        // 运行中删除项目 Key：立即生效（用户 Key 保留）。
        write_settings_file(&project_path, "{}");
        assert_eq!(registry.configured_platforms(), vec![CePlatform::Fofa]);
        let statuses = settings.statuses();
        assert!(!statuses.iter().find(|s| s.platform == CePlatform::Quake).unwrap().configured);
        assert!(statuses.iter().find(|s| s.platform == CePlatform::Fofa).unwrap().configured);

        // 运行中删除用户配置文件：全部变为未配置。
        std::fs::remove_file(&user_path).unwrap();
        assert!(registry.configured_platforms().is_empty());
        assert!(settings.statuses().iter().all(|s| !s.configured));

        // 配置文件损坏：沿用上一次成功读取的值（全部未配置）并给出配置读取失败说明。
        write_settings_file(&project_path, "{broken");
        let statuses = settings.statuses();
        assert!(statuses.iter().all(|s| !s.configured));
        let err = statuses[0].config_error.clone().expect("config error");
        assert!(err.contains("配置读取失败"), "{err}");
        assert!(err.contains("已沿用上一次成功读取的值"), "{err}");
        assert!(!err.contains("PLACEHOLDER"), "{err}");

        // 修复并新增 Key：立即生效，错误说明清除。
        write_settings_file(
            &project_path,
            &settings_json_with_key("shodan_key", "PLACEHOLDER_NEW_SHODAN"),
        );
        assert_eq!(registry.configured_platforms(), vec![CePlatform::Shodan]);
        assert!(settings
            .statuses()
            .iter()
            .all(|s| s.config_error.is_none() && !s.config_error.as_deref().unwrap_or("").contains("PLACEHOLDER")));
    }

    #[tokio::test]
    async fn domain_source_wrapper_dynamic_config_add_modify_delete_and_corrupt() {
        use crate::agents::testing::TempDir;
        use crate::assets::ce_sources::test_support::{
            hot_settings_source, local_policy, settings_json_with_key, start_mock,
            write_settings_file, MockReply,
        };
        use crate::assets::{
            AssetStore, AssetStoreConfig, DomainCollectOptions, DomainSourceContext, RateLimiter,
        };
        use std::sync::atomic::AtomicUsize;

        let mock = start_mock(|_| {
            MockReply::json(r#"{"error":false,"results":["api.example.com"]}"#)
        })
        .await;
        let dir = TempDir::new("ce-domain-hot");
        let (settings, project_path) = hot_settings_source(&dir);
        let fofa = Arc::new(fofa::FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            mock.base.clone(),
            mock.base.clone(),
        ));
        let source = CeDomainSource::new(fofa);
        let ctx = DomainSourceContext {
            target_domain: "example.com".into(),
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: None,
            policy: local_policy(),
            traffic: None,
            assets: Arc::new(AssetStore::new(AssetStoreConfig::default())),
            options: DomainCollectOptions::default(),
            rate_limiter: Arc::new(RateLimiter::new(1000.0)),
            query_budget: Arc::new(AtomicUsize::new(10)),
            cancel_flag: None,
        };

        // 未配置：跳过且不发请求。
        assert!(!source.configured());
        assert!(source.collect(&ctx).await.unwrap().is_empty());
        assert_eq!(mock.request_count(), 0);

        // 运行中新增 Key：立即生效。
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_HOT_KEY_A"),
        );
        assert!(source.configured());
        let candidates = source.collect(&ctx).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].domain, "api.example.com");
        assert_eq!(mock.requests()[0].query_value("key"), Some("PLACEHOLDER_HOT_KEY_A"));

        // 运行中修改 Key：立即使用新值。
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_HOT_KEY_B"),
        );
        source.collect(&ctx).await.unwrap();
        assert_eq!(mock.requests()[1].query_value("key"), Some("PLACEHOLDER_HOT_KEY_B"));

        // 配置损坏：沿用上一次成功读取的 Key，并在候选中附带说明。
        write_settings_file(&project_path, "{\"fofa_key\":");
        assert!(source.configured());
        let candidates = source.collect(&ctx).await.unwrap();
        assert_eq!(mock.requests()[2].query_value("key"), Some("PLACEHOLDER_HOT_KEY_B"));
        let warning = candidates[0]
            .attributes
            .get("config_warning")
            .and_then(serde_json::Value::as_str)
            .expect("config_warning attribute");
        assert!(warning.contains("配置读取失败"), "{warning}");
        assert!(!warning.contains("PLACEHOLDER"), "{warning}");

        // 运行中删除 Key：变为未配置且不再发请求。
        write_settings_file(&project_path, "{}");
        assert!(!source.configured());
        assert!(source.collect(&ctx).await.unwrap().is_empty());
        assert_eq!(mock.request_count(), 3);
    }

    #[tokio::test]
    async fn corrupted_config_without_cache_reports_error_without_request() {
        use crate::agents::testing::TempDir;
        use crate::assets::ce_sources::test_support::{
            hot_settings_source, local_policy, start_mock, write_settings_file, MockReply,
        };
        use crate::assets::{
            AssetStore, AssetStoreConfig, DomainCollectOptions, DomainSourceContext, RateLimiter,
        };
        use std::sync::atomic::AtomicUsize;

        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["api.example.com"]}"#)).await;
        let dir = TempDir::new("ce-domain-hot-broken");
        let (settings, project_path) = hot_settings_source(&dir);
        write_settings_file(&project_path, "{broken");
        let fofa = Arc::new(fofa::FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            mock.base.clone(),
            mock.base.clone(),
        ));
        let source = CeDomainSource::new(fofa.clone());
        let ctx = DomainSourceContext {
            target_domain: "example.com".into(),
            project_id: Some("p1".into()),
            session_id: Some("s1".into()),
            scope: None,
            policy: local_policy(),
            traffic: None,
            assets: Arc::new(AssetStore::new(AssetStoreConfig::default())),
            options: DomainCollectOptions::default(),
            rate_limiter: Arc::new(RateLimiter::new(1000.0)),
            query_budget: Arc::new(AtomicUsize::new(10)),
            cancel_flag: None,
        };
        assert!(!source.configured());
        let err = source.collect(&ctx).await.unwrap_err();
        assert!(err.contains("配置读取失败"), "{err}");
        assert!(err.contains("没有可沿用的历史配置"), "{err}");
        assert!(!err.contains("PLACEHOLDER"), "{err}");
        assert_eq!(mock.request_count(), 0);

        // 注册表查询同样返回带说明的配置读取错误，不消耗预算。
        let registry = CeRegistry::from_sources(vec![fofa]);
        let policy = local_policy();
        let query_ctx = CeQueryContext::new(&policy, None);
        let budget = CeQueryBudget::new(5);
        let err = registry
            .query_domain(CePlatform::Fofa, "example.com", &query_ctx, &budget)
            .await
            .unwrap_err();
        assert!(matches!(err, CeError::ConfigLoad { .. }));
        assert!(err.to_string().contains("配置读取失败"), "{err}");
        assert_eq!(budget.used(), 0);
        assert_eq!(mock.request_count(), 0);
    }
}
