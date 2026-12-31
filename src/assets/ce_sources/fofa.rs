//! FOFA 适配器（镜像站 fofoapi.com）。
//!
//! - 主地址 `https://fofoapi.com`（HTTPS）；原备用地址 `http://107.173.248.139:18999` 是明文
//!   HTTP，无法确认其支持 HTTPS，因此**不再自动重试备用地址**：主地址失败时直接返回错误，
//!   并在错误信息中说明备用地址因不加密而未使用（任何情况下都不会把带 Key 的请求发往明文
//!   HTTP 外部地址；本机回环测试地址除外）；
//! - 查询接口 `GET /api/v1/search/all`（参数 `key`、`qbase64`）；`/api/v1/search/next`
//!   用于连续翻页；`/api/v1/search/stats` 每次固定消耗 1000 条配额，域名收集**不调用**；
//!   `/api/v1/info/my` 不消耗配额，用于连通性与配置检查；
//! - 响应内容出现「已用完」字样表示配额用完，必须立即停止；
//! - 域名收集只使用 `domain` 与 `cert` 相关语法；只提取域名相关字段，不保存端口信息；
//! - Key 只放在 URL 查询参数里，任何错误消息都会脱敏。

use super::config_source::{CeKeySource, CeSettingsSource};
use super::transport::{self, TransportRequest};
use super::{
    CeDomainHit, CeError, CePlatform, CeQueryContext, CeSource, CeSourceConfigStatus,
    attach_config_warning, normalize_hostname, normalize_ip, normalize_target_domain,
    with_config_warning,
};
use crate::fetch::http::redact_url;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use url::Url;

/// FOFA 镜像站主地址（HTTPS）。
pub const FOFA_PRIMARY_BASE_URL: &str = "https://fofoapi.com";
/// FOFA 镜像站备用地址（明文 HTTP，不加密；出于安全考虑不再自动重试或发送 Key）。
pub const FOFA_BACKUP_BASE_URL: &str = "http://107.173.248.139:18999";
/// FOFA 固定受信主机清单（仅这些主机可在项目授权范围较窄时仍被查询；备用地址主机只在清单中
/// 登记，实际请求不会发往明文 HTTP 备用地址）。
pub const FOFA_TRUSTED_HOSTS: &[&str] = &["fofoapi.com", "107.173.248.139"];
/// 查询接口路径。
pub const FOFA_SEARCH_PATH: &str = "/api/v1/search/all";
/// 连续翻页接口路径（当前域名收集未使用）。
pub const FOFA_NEXT_PATH: &str = "/api/v1/search/next";
/// 统计接口路径（每次固定消耗 1000 条配额，域名收集不调用）。
pub const FOFA_STATS_PATH: &str = "/api/v1/search/stats";
/// 用户信息接口路径（不消耗配额，用于连通性与配置检查）。
pub const FOFA_INFO_PATH: &str = "/api/v1/info/my";
/// 响应中出现该字样表示配额已用完，必须立即停止。
const QUOTA_EXHAUSTED_MARKER: &str = "已用完";
/// 主地址失败时的固定说明：明文备用地址不会被自动使用。
const FOFA_BACKUP_NOT_USED_NOTE: &str =
    "备用地址使用明文 HTTP（不加密），出于安全考虑未自动重试";

/// 构造 FOFA 域名收集查询语句。使用镜像站支持的 `domain` 与 `cert` 语法
/// （不使用 `*=`，不同时使用 after/before）。
pub fn build_fofa_query(target_domain: &str) -> String {
    format!("domain=\"{target_domain}\" || cert=\"{target_domain}\"")
}

/// 构造查询地址（`qbase64` 为查询语句的标准 Base64 编码，`key` 为 API Key）。
fn build_fofa_url(base: &str, path: &str, api_key: &str, params: &[(&str, &str)]) -> Result<String, CeError> {
    let full = format!("{}{}", base.trim_end_matches('/'), path);
    let mut url = Url::parse(&full).map_err(|e| CeError::Parse {
        platform: CePlatform::Fofa,
        message: format!("FOFA 接口地址无效：{e}"),
    })?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
        pairs.append_pair("key", api_key);
    }
    Ok(url.into())
}

/// FOFA 账号信息（`/api/v1/info/my`，不消耗配额）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FofaAccountInfo {
    pub reachable: bool,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// 配置读取失败但沿用了上一次成功读取的 Key 时的说明（不含任何 Key）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_warning: Option<String>,
}

/// FOFA 适配器。
#[derive(Debug, Clone)]
pub struct FofaSource {
    key_source: CeKeySource,
    primary_base: String,
}

impl FofaSource {
    /// 使用默认主地址（HTTPS）创建静态 Key 适配器。`api_key` 为 `None` 或空值时视为未配置。
    pub fn new(api_key: Option<String>) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            primary_base: FOFA_PRIMARY_BASE_URL.to_string(),
        }
    }

    /// 指定主地址（测试或代理环境使用，静态 Key）。`backup_base` 参数仅为兼容旧调用保留，
    /// 明文 HTTP 备用地址不会被使用。
    pub fn with_endpoints(
        api_key: Option<String>,
        primary_base: impl Into<String>,
        _backup_base: impl Into<String>,
    ) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            primary_base: primary_base.into(),
        }
    }

    /// 动态配置版本：每次查询/状态检查时从 [`CeSettingsSource`] 重新读取当前 Key
    /// （新增、修改、删除 Key 后立即生效，无需重启）。使用默认主地址（HTTPS）。
    pub fn from_settings(settings: Arc<CeSettingsSource>) -> Self {
        Self {
            key_source: CeKeySource::dynamic(settings),
            primary_base: FOFA_PRIMARY_BASE_URL.to_string(),
        }
    }

    /// 动态配置版本 + 指定主地址（测试使用）。`_backup_base` 仅为兼容旧调用保留。
    pub fn from_settings_with_endpoints(
        settings: Arc<CeSettingsSource>,
        primary_base: impl Into<String>,
        _backup_base: impl Into<String>,
    ) -> Self {
        Self {
            key_source: CeKeySource::dynamic(settings),
            primary_base: primary_base.into(),
        }
    }

    fn resolve_key(&self) -> Result<super::config_source::ResolvedKey, CeError> {
        self.key_source
            .lookup(CePlatform::Fofa)
            .resolve(CePlatform::Fofa)
    }

    /// 只请求主地址（HTTPS）。主地址失败时直接返回错误，并说明明文 HTTP 备用地址未使用；
    /// 不自动重试备用地址，任何情况下都不会把带 Key 的请求发往明文 HTTP 外部地址。
    /// 响应内容出现「已用完」时立即返回 [`CeError::QuotaExhausted`]。配置读取失败但沿用旧 Key
    /// 时，返回的 `warning` 会附加到错误消息或成功结果上。
    async fn request_primary<T>(
        &self,
        path: &str,
        params: &[(&str, &str)],
        ctx: &CeQueryContext<'_>,
        parse: impl Fn(&str, &[String]) -> Result<T, CeError>,
    ) -> Result<(T, Option<String>), CeError> {
        let resolved = self.resolve_key()?;
        let key = resolved.key.as_str();
        let secrets = resolved.secrets;
        let warning = resolved.warning;
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let url = match build_fofa_url(&self.primary_base, path, key, params) {
            Ok(url) => url,
            Err(err) => return Err(with_backup_note_error(err, &warning, &secrets)),
        };
        ensure_secure_fofa_endpoint(&url, &warning, &secrets)?;
        let request = TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: ctx.policy,
            scope: ctx.scope,
            trusted_hosts: FOFA_TRUSTED_HOSTS,
            secrets: &secrets,
        };
        match transport::send(request).await {
            Ok(resp) => {
                // 配额用完必须立即停止（继续请求可能被封禁）。
                if resp.body.contains(QUOTA_EXHAUSTED_MARKER) {
                    return Err(CeError::QuotaExhausted {
                        platform: CePlatform::Fofa,
                        message: with_config_warning(
                            "接口返回内容提示配额已用完，必须立即停止查询".to_string(),
                            &warning,
                            &secrets,
                        ),
                    });
                }
                if (200..300).contains(&resp.status) {
                    match parse(&resp.body, &secrets) {
                        Ok(value) => Ok((value, warning)),
                        Err(err) => Err(with_backup_note_error(err, &warning, &secrets)),
                    }
                } else {
                    let message = transport::http_status_error(
                        "FOFA",
                        &url,
                        resp.status,
                        &resp.body,
                        &secrets,
                    );
                    Err(CeError::Http {
                        platform: CePlatform::Fofa,
                        message: with_config_warning(
                            format!("主地址请求失败：{message}；{FOFA_BACKUP_NOT_USED_NOTE}"),
                            &warning,
                            &secrets,
                        ),
                    })
                }
            }
            Err(err) => Err(CeError::Http {
                platform: CePlatform::Fofa,
                message: with_config_warning(
                    format!(
                        "主地址（{}）请求失败：{err}；{FOFA_BACKUP_NOT_USED_NOTE}",
                        redact_url(&url)
                    ),
                    &warning,
                    &secrets,
                ),
            }),
        }
    }

    /// 连通性与配置检查：调用 `/api/v1/info/my`（不消耗查询配额，也不占用任务查询预算）。
    pub async fn check_connection(
        &self,
        ctx: &CeQueryContext<'_>,
    ) -> Result<FofaAccountInfo, CeError> {
        let (mut info, warning) = self
            .request_primary(FOFA_INFO_PATH, &[], ctx, parse_fofa_info_response)
            .await?;
        if warning.is_some() {
            info.config_warning = warning;
        }
        Ok(info)
    }
}

/// 禁止把带 Key 的请求发往明文 HTTP 外部地址（本机回环测试地址除外）。
fn ensure_secure_fofa_endpoint(
    url: &str,
    warning: &Option<String>,
    secrets: &[String],
) -> Result<(), CeError> {
    let parsed = Url::parse(url).map_err(|e| {
        CeError::Parse {
            platform: CePlatform::Fofa,
            message: with_config_warning(
                format!("FOFA 接口地址无效：{e}"),
                warning,
                secrets,
            ),
        }
    })?;
    if parsed.scheme() == "https" {
        return Ok(());
    }
    let host = parsed.host_str().unwrap_or("");
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .ok()
            .is_some_and(|ip| ip.is_loopback());
    if loopback {
        Ok(())
    } else {
        Err(CeError::Http {
            platform: CePlatform::Fofa,
            message: with_config_warning(
                format!(
                    "拒绝通过明文 HTTP 向非本机地址发送 FOFA API Key；{FOFA_BACKUP_NOT_USED_NOTE}"
                ),
                warning,
                secrets,
            ),
        })
    }
}

/// 在主地址错误消息末尾补充“明文备用地址未使用”的说明，并保持错误类型与脱敏。
fn with_backup_note_error(
    err: CeError,
    warning: &Option<String>,
    secrets: &[String],
) -> CeError {
    let append = |message: String| {
        with_config_warning(
            format!("{message}；{FOFA_BACKUP_NOT_USED_NOTE}"),
            warning,
            secrets,
        )
    };
    match err {
        CeError::InvalidTarget(message) => CeError::InvalidTarget(append(message)),
        CeError::QuotaExhausted { platform, message } => {
            CeError::QuotaExhausted { platform, message: append(message) }
        }
        CeError::Http { platform, message } => {
            CeError::Http { platform, message: append(message) }
        }
        CeError::Api { platform, message } => {
            CeError::Api { platform, message: append(message) }
        }
        CeError::Parse { platform, message } => {
            CeError::Parse { platform, message: append(message) }
        }
        other => other,
    }
}

#[async_trait]
impl CeSource for FofaSource {
    fn platform(&self) -> CePlatform {
        CePlatform::Fofa
    }

    fn is_configured(&self) -> bool {
        self.config_status().configured
    }

    fn config_status(&self) -> CeSourceConfigStatus {
        let lookup = self.key_source.lookup(CePlatform::Fofa);
        CeSourceConfigStatus {
            configured: lookup.is_configured(),
            config_error: lookup.config_error().map(str::to_string),
        }
    }

    async fn query_domain(
        &self,
        target: &str,
        ctx: &CeQueryContext<'_>,
    ) -> Result<Vec<CeDomainHit>, CeError> {
        let domain = normalize_target_domain(target)?;
        let query = build_fofa_query(&domain);
        let qbase64 = STANDARD.encode(query.as_bytes());
        let (mut hits, warning) = self
            .request_primary(
                FOFA_SEARCH_PATH,
                &[("qbase64", qbase64.as_str())],
                ctx,
                parse_fofa_search_response,
            )
            .await?;
        attach_config_warning(&mut hits, &warning);
        Ok(hits)
    }
}

/// 解析 `/api/v1/search/all` 响应。兼容以下 `results` 形态：
/// - 字符串数组（默认字段）；
/// - 数组的数组（配合响应里的 `fields` 字段，或按内容自动识别主机名/IP/标题）；
/// - 对象数组（`host` / `domain` / `hostname` / `ip` / `title`）。
///
/// 只提取域名相关字段与 IP/标题辅助线索，**不提取端口**。
pub fn parse_fofa_search_response(
    body: &str,
    secrets: &[String],
) -> Result<Vec<CeDomainHit>, CeError> {
    let value: Value = serde_json::from_str(body).map_err(|e| CeError::Parse {
        platform: CePlatform::Fofa,
        message: transport::scrub_text(&format!("响应不是合法 JSON：{e}"), secrets),
    })?;
    if let Some(error_flag) = value.get("error") {
        let is_error = error_flag.as_bool().unwrap_or(false)
            || error_flag
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        if is_error {
            let raw_msg = ["errmsg", "msg", "message"]
                .iter()
                .find_map(|k| value.get(*k).and_then(Value::as_str))
                .unwrap_or("未知错误");
            return Err(CeError::Api {
                platform: CePlatform::Fofa,
                message: transport::scrub_text(raw_msg, secrets),
            });
        }
    }

    let fields: Option<Vec<String>> = value.get("fields").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_ascii_lowercase()))
            .collect()
    });
    let items = value
        .get("results")
        .or_else(|| value.get("data"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut hits: Vec<CeDomainHit> = Vec::new();
    for item in &items {
        let mut domains: Vec<String> = Vec::new();
        let mut ip: Option<String> = None;
        let mut title: Option<String> = None;

        match item {
            Value::String(s) => {
                if let Some(domain) = normalize_hostname(s) {
                    domains.push(domain);
                }
            }
            Value::Object(map) => {
                for key in ["host", "hostname", "url", "domain", "link"] {
                    if let Some(raw) = map.get(key).and_then(Value::as_str)
                        && let Some(domain) = normalize_hostname(raw)
                    {
                        domains.push(domain);
                    }
                }
                if let Some(raw) = map.get("ip").and_then(Value::as_str) {
                    ip = normalize_ip(raw);
                }
                if let Some(raw) = map.get("title").and_then(Value::as_str) {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        title = Some(trimmed.chars().take(200).collect());
                    }
                }
            }
            Value::Array(cells) => {
                for (index, cell) in cells.iter().enumerate() {
                    let Some(raw) = cell.as_str() else { continue };
                    let field = fields.as_ref().and_then(|f| f.get(index)).map(String::as_str);
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match field {
                        Some("ip") => {
                            if let Some(parsed) = normalize_ip(trimmed) {
                                ip = Some(parsed);
                            }
                        }
                        Some("title") => {
                            title = Some(trimmed.chars().take(200).collect());
                        }
                        Some("port") => {
                            // 只查域名，不保存端口信息。
                        }
                        Some("host" | "hostname" | "url" | "domain" | "link") => {
                            if let Some(domain) = normalize_hostname(trimmed) {
                                domains.push(domain);
                            }
                        }
                        Some(_) => {}
                        None => {
                            if let Some(domain) = normalize_hostname(trimmed) {
                                domains.push(domain);
                            } else if let Some(parsed) = normalize_ip(trimmed) {
                                if ip.is_none() {
                                    ip = Some(parsed);
                                }
                            } else if title.is_none()
                                && !trimmed.chars().all(|c| c.is_ascii_digit())
                            {
                                title = Some(trimmed.chars().take(200).collect());
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        for domain in domains {
            if let Some(existing) = hits.iter_mut().find(|h| h.domain == domain) {
                if existing.ip.is_none() {
                    existing.ip = ip.clone();
                }
                if existing.title.is_none() {
                    existing.title = title.clone();
                }
            } else {
                hits.push(CeDomainHit {
                    domain,
                    ip: ip.clone(),
                    title: title.clone(),
                    platform: CePlatform::Fofa,
                    config_warning: None,
                });
            }
        }
    }
    Ok(hits)
}

/// 解析 `/api/v1/info/my` 响应（不包含任何凭证字段）。
pub fn parse_fofa_info_response(
    body: &str,
    secrets: &[String],
) -> Result<FofaAccountInfo, CeError> {
    let value: Value = serde_json::from_str(body).map_err(|e| CeError::Parse {
        platform: CePlatform::Fofa,
        message: transport::scrub_text(&format!("响应不是合法 JSON：{e}"), secrets),
    })?;
    let error_flag = value.get("error").and_then(Value::as_bool).unwrap_or(false);
    let raw_msg = ["errmsg", "msg", "message"]
        .iter()
        .find_map(|k| value.get(*k).and_then(Value::as_str));
    if error_flag {
        return Err(CeError::Api {
            platform: CePlatform::Fofa,
            message: transport::scrub_text(raw_msg.unwrap_or("账号信息查询失败"), secrets),
        });
    }
    let username = ["username", "name", "email"]
        .iter()
        .find_map(|k| value.get(*k).and_then(Value::as_str))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let vip = ["isvip", "is_vip", "vip", "isVip"]
        .iter()
        .find_map(|k| value.get(*k).and_then(|v| v.as_bool().or_else(|| v.as_str().map(|s| s.eq_ignore_ascii_case("true")))));
    Ok(FofaAccountInfo {
        reachable: true,
        configured: true,
        username,
        vip,
        message: raw_msg.map(|s| transport::scrub_text(s, secrets)),
        config_warning: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::ce_sources::test_support::{
        hot_settings_source, local_policy, settings_json_with_key, start_mock, write_settings_file,
        MockReply,
    };
    use crate::assets::ce_sources::{CeQueryBudget, CeRegistry};
    use crate::browser::policy::BrowserPolicyConfig;
    use crate::scope::ScopePolicy;
    use std::collections::HashMap;
    use std::sync::Arc;

    const TEST_KEY: &str = "TEST_FOFA_KEY_PLACEHOLDER";

    fn ctx_with<'a>(
        policy: &'a BrowserPolicyConfig,
        scope: Option<&'a ScopePolicy>,
    ) -> CeQueryContext<'a> {
        CeQueryContext::new(policy, scope)
    }

    #[test]
    fn query_builder_uses_domain_and_cert_syntax() {
        assert_eq!(
            build_fofa_query("example.com"),
            "domain=\"example.com\" || cert=\"example.com\""
        );
        let encoded = STANDARD.encode(build_fofa_query("example.com").as_bytes());
        let decoded = STANDARD.decode(encoded).unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "domain=\"example.com\" || cert=\"example.com\""
        );
    }

    #[test]
    fn parses_array_rows_with_fields_and_strips_ports() {
        let body = r#"{
            "error": false,
            "fields": ["host", "ip", "port", "title", "domain"],
            "results": [
                ["https://api.example.com:8443/login", "93.184.216.34", "8443", "Example API", "example.com"],
                ["cdn.example.com", "93.184.216.35", 443, "CDN", "example.com"],
                ["http://other.test:8080", "1.1.1.1", "8080", "Other", "other.test"]
            ]
        }"#;
        let hits = parse_fofa_search_response(body, &[]).unwrap();
        assert_eq!(
            hits.iter().map(|h| h.domain.as_str()).collect::<Vec<_>>(),
            vec!["api.example.com", "example.com", "cdn.example.com", "other.test"]
        );
        assert_eq!(hits[0].ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(hits[0].title.as_deref(), Some("Example API"));
        assert_eq!(hits[0].platform, CePlatform::Fofa);
        for hit in &hits {
            assert!(!hit.domain.contains(':'));
            assert!(!hit.domain.contains("8443"));
        }
    }

    #[test]
    fn parses_object_rows_and_string_rows() {
        let body = r#"{
            "error": false,
            "results": [
                {"host": "https://a.example.com:9443", "ip": "10.0.0.1", "title": "A"},
                "b.example.com:443",
                {"domain": "sub.example.com", "title": "Sub"}
            ]
        }"#;
        let hits = parse_fofa_search_response(body, &[]).unwrap();
        let domains: Vec<&str> = hits.iter().map(|h| h.domain.as_str()).collect();
        assert_eq!(domains, vec!["a.example.com", "b.example.com", "sub.example.com"]);
    }

    #[test]
    fn parse_error_flags_and_scrubs_secret() {
        let body = format!(
            r#"{{"error": true, "errmsg": "bad key={TEST_KEY}"}}"#
        );
        let err = parse_fofa_search_response(&body, &[TEST_KEY.to_string()]).unwrap_err();
        assert!(matches!(err, CeError::Api { .. }));
        assert!(!err.to_string().contains(TEST_KEY));
        assert!(err.to_string().contains("key=***"));
    }

    #[tokio::test]
    async fn primary_success_parses_without_touching_backup() {
        let primary = start_mock(|req| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, FOFA_SEARCH_PATH);
            MockReply::json(
                r#"{"error":false,"results":[["https://sub.example.com:8443","93.184.216.34","8443","Sub","example.com"]]}"#,
            )
        })
        .await;
        let backup = start_mock(|_| MockReply::status(500, "should not be called")).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary.base.clone(), backup.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        let hits = source.query_domain("Example.COM", &ctx).await.unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|h| h.domain == "sub.example.com"));
        assert_eq!(primary.request_count(), 1);
        assert_eq!(backup.request_count(), 0);

        let req = &primary.requests()[0];
        assert_eq!(req.query_value("key"), Some(TEST_KEY));
        let qbase64 = req.query_value("qbase64").unwrap();
        let decoded = String::from_utf8(STANDARD.decode(qbase64).unwrap()).unwrap();
        assert_eq!(decoded, "domain=\"example.com\" || cert=\"example.com\"");
    }

    #[tokio::test]
    async fn primary_failure_does_not_retry_plaintext_backup_and_explains() {
        let primary = start_mock(|_| MockReply::status(502, "bad gateway")).await;
        let backup = start_mock(|_| MockReply::json(r#"{"error":false,"results":["backup.example.com"]}"#)).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary.base.clone(), backup.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::Http { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("主地址"), "{msg}");
        assert!(msg.contains("HTTP 502"), "{msg}");
        assert!(msg.contains("明文"), "{msg}");
        assert!(msg.contains("备用地址"), "{msg}");
        assert!(!msg.contains(TEST_KEY), "{msg}");
        assert_eq!(primary.request_count(), 1);
        assert_eq!(backup.request_count(), 0, "plaintext backup must never be called");
    }

    #[tokio::test]
    async fn primary_bad_body_or_business_error_returns_error_without_backup() {
        let primary = start_mock(|_| MockReply::json("<html>bad gateway mirror</html>")).await;
        let backup = start_mock(|_| MockReply::json(r#"{"error":false,"results":["ok.example.com"]}"#)).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary.base.clone(), backup.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, CeError::Parse { .. }), "{err:?}");
        assert!(msg.contains("明文"), "{msg}");
        assert!(msg.contains("备用地址"), "{msg}");
        assert!(!msg.contains(TEST_KEY), "{msg}");
        assert_eq!(primary.request_count(), 1);
        assert_eq!(backup.request_count(), 0);

        // 业务错误（非配额）同样不重试明文备用地址。
        let primary_err = start_mock(|_| MockReply::json(r#"{"error":true,"errmsg":"mirror busy"}"#)).await;
        let source2 = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary_err.base.clone(), backup.base.clone());
        let err = source2.query_domain("example.com", &ctx).await.unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, CeError::Api { .. }), "{err:?}");
        assert!(msg.contains("mirror busy"), "{msg}");
        assert!(msg.contains("明文"), "{msg}");
        assert!(msg.contains("备用地址"), "{msg}");
        assert!(!msg.contains(TEST_KEY));
        assert_eq!(primary_err.request_count(), 1);
        assert_eq!(backup.request_count(), 0);
    }

    #[tokio::test]
    async fn primary_http_failure_returns_clear_error_and_no_plaintext_retry() {
        let primary = start_mock(|_| MockReply::status(500, "primary down")).await;
        let backup = start_mock(|_| MockReply::status(503, "backup down")).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary.base.clone(), backup.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::Http { .. }));
        let msg = err.to_string();
        assert!(msg.contains("主地址"), "{msg}");
        assert!(msg.contains("HTTP 500"), "{msg}");
        assert!(msg.contains("明文"), "{msg}");
        assert!(msg.contains("备用地址"), "{msg}");
        assert!(!msg.contains("HTTP 503"), "backup must not be contacted: {msg}");
        assert!(!msg.contains(TEST_KEY));
        assert_eq!(primary.request_count(), 1);
        assert_eq!(backup.request_count(), 0);
    }

    #[tokio::test]
    async fn plaintext_non_loopback_endpoint_is_refused_without_sending_key() {
        let source = FofaSource::with_endpoints(
            Some(TEST_KEY.into()),
            "http://203.0.113.1:18999",
            "http://203.0.113.1:18999",
        );
        assert!(source.primary_base.starts_with("http://"));
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, CeError::Http { .. }), "{err:?}");
        assert!(msg.contains("明文"), "{msg}");
        assert!(msg.contains("拒绝通过明文 HTTP"), "{msg}");
        assert!(!msg.contains(TEST_KEY), "{msg}");
        // 生产默认主地址必须是 HTTPS。
        let default_source = FofaSource::new(Some(TEST_KEY.into()));
        assert!(default_source.primary_base.starts_with("https://"));
    }

    #[tokio::test]
    async fn quota_exhausted_stops_immediately_without_backup_retry() {
        let primary = start_mock(|_| {
            MockReply::json(r#"{"error":true,"errmsg":"今日查询配额已用完"}"#)
        })
        .await;
        let backup = start_mock(|_| MockReply::json(r#"{"error":false,"results":["nope.example.com"]}"#)).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary.base.clone(), backup.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::QuotaExhausted { .. }));
        assert!(err.stops_task());
        assert!(!err.to_string().contains(TEST_KEY));
        assert_eq!(primary.request_count(), 1);
        assert_eq!(backup.request_count(), 0);
    }

    #[tokio::test]
    async fn info_endpoint_used_for_connection_check() {
        let primary = start_mock(|req| {
            assert_eq!(req.path, FOFA_INFO_PATH);
            MockReply::json(r#"{"error":false,"username":"tester","isvip":true,"message":"ok"}"#)
        })
        .await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), primary.base.clone(), primary.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        let info = source.check_connection(&ctx).await.unwrap();
        assert!(info.reachable && info.configured);
        assert_eq!(info.username.as_deref(), Some("tester"));
        assert_eq!(info.vip, Some(true));
        assert_eq!(primary.request_count(), 1);
        assert!(primary.requests().iter().all(|r| r.path != FOFA_SEARCH_PATH && r.path != FOFA_STATS_PATH));
    }

    #[tokio::test]
    async fn unconfigured_sends_no_request() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":[]}"#)).await;
        let source = FofaSource::with_endpoints(Some("   ".into()), mock.base.clone(), mock.base.clone());
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert!(err.to_string().contains("fofa_key"));
        assert_eq!(mock.request_count(), 0);
    }

    #[tokio::test]
    async fn default_policy_blocks_loopback_mock() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["x.example.com"]}"#)).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), mock.base.clone(), mock.base.clone());
        let policy = BrowserPolicyConfig::default();
        let ctx = ctx_with(&policy, None);
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(err.to_string().contains("blocked by policy"), "{err}");
        assert_eq!(mock.request_count(), 0);
    }

    #[test]
    fn fixed_trusted_host_list_covers_fofa_and_rejects_lookalikes() {
        assert!(super::transport::is_trusted_host(
            "https://fofoapi.com/api/v1/search/all?key=PLACEHOLDER",
            FOFA_TRUSTED_HOSTS
        ));
        assert!(super::transport::is_trusted_host(
            "https://107.173.248.139:18999/api/v1/search/all?key=PLACEHOLDER",
            FOFA_TRUSTED_HOSTS
        ));
        assert!(!super::transport::is_trusted_host(
            "http://107.173.248.139:18999/api/v1/search/all?key=PLACEHOLDER",
            FOFA_TRUSTED_HOSTS
        ));
        assert!(!super::transport::is_trusted_host(
            "https://fofoapi.com.evil.example/api/v1/search/all?key=PLACEHOLDER",
            FOFA_TRUSTED_HOSTS
        ));
        let narrow = ScopePolicy { domains: vec!["authorized.example".into()], ..ScopePolicy::default() };
        assert!(super::transport::check_scope(
            "https://fofoapi.com/api/v1/search/all?key=PLACEHOLDER",
            &narrow,
            FOFA_TRUSTED_HOSTS
        )
        .is_ok());
        assert!(super::transport::check_scope(
            "https://evil.example/api/v1/search/all?key=PLACEHOLDER",
            &narrow,
            FOFA_TRUSTED_HOSTS
        )
        .is_err());
    }

    #[tokio::test]
    async fn untrusted_mock_host_is_subject_to_project_scope() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["x.example.com"]}"#)).await;
        let source = FofaSource::with_endpoints(Some(TEST_KEY.into()), mock.base.clone(), mock.base.clone());
        let policy = local_policy();
        let narrow = ScopePolicy { domains: vec!["authorized.example".into()], ..ScopePolicy::default() };
        let ctx = ctx_with(&policy, Some(&narrow));
        let err = source.query_domain("unrelated.example", &ctx).await.unwrap_err();
        assert!(err.to_string().contains("out of scope"), "{err}");
        assert_eq!(mock.request_count(), 0);

        // 项目授权范围明确允许该主机（回环网段）时放行。
        let allow_local = ScopePolicy { cidrs: vec!["127.0.0.0/8".into()], ..ScopePolicy::default() };
        let ctx = ctx_with(&policy, Some(&allow_local));
        let hits = source.query_domain("unrelated.example", &ctx).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(mock.request_count(), 1);
    }

    #[tokio::test]
    async fn registry_respects_budget_and_skips_unconfigured() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["a.example.com"]}"#)).await;
        let source = Arc::new(FofaSource::with_endpoints(Some(TEST_KEY.into()), mock.base.clone(), mock.base.clone()));
        let registry = CeRegistry::from_sources(vec![source]);
        assert_eq!(registry.configured_platforms(), vec![CePlatform::Fofa]);
        let status = registry.status();
        assert_eq!(status.len(), 4);
        assert!(status.iter().find(|s| s.platform == CePlatform::Fofa).unwrap().configured);
        assert!(!status.iter().find(|s| s.platform == CePlatform::Shodan).unwrap().configured);

        let policy = local_policy();
        let ctx = ctx_with(&policy, None);
        let budget = CeQueryBudget::new(1);
        assert!(registry.query_domain(CePlatform::Fofa, "example.com", &ctx, &budget).await.is_ok());
        let err = registry
            .query_domain(CePlatform::Fofa, "example.com", &ctx, &budget)
            .await
            .unwrap_err();
        assert!(matches!(err, CeError::BudgetExhausted { used: 1, limit: 1 }));
        assert!(err.needs_user_confirmation());
        assert_eq!(mock.request_count(), 1);

        // 未配置的平台不消耗预算也不发请求。
        let err = registry
            .query_domain(CePlatform::Shodan, "example.com", &ctx, &budget)
            .await
            .unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert_eq!(mock.request_count(), 1);
        assert_eq!(budget.used(), 1);

        let results = registry.query_domain_all("example.com", &ctx, &CeQueryBudget::per_task()).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].1.is_ok());
    }

    #[tokio::test]
    async fn dynamic_key_add_modify_delete_takes_effect_without_restart() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["api.example.com"]}"#)).await;
        let dir = TempDir::new("fofa-hot-key");
        let (settings, project_path) = hot_settings_source(&dir);
        let source = FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            mock.base.clone(),
            mock.base.clone(),
        );
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        // 1) 未配置：不发请求。
        assert!(!source.is_configured());
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert_eq!(mock.request_count(), 0);

        // 2) 运行中新增 Key：立即生效。
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_FOFA_KEY_ADDED"),
        );
        assert!(source.is_configured());
        assert!(source.query_domain("example.com", &ctx).await.is_ok());
        assert_eq!(mock.request_count(), 1);
        assert_eq!(
            mock.requests()[0].query_value("key"),
            Some("PLACEHOLDER_FOFA_KEY_ADDED")
        );

        // 3) 运行中修改 Key：立即使用新值。
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_FOFA_KEY_UPDATED"),
        );
        assert!(source.query_domain("example.com", &ctx).await.is_ok());
        assert_eq!(mock.request_count(), 2);
        assert_eq!(
            mock.requests()[1].query_value("key"),
            Some("PLACEHOLDER_FOFA_KEY_UPDATED")
        );

        // 4) 运行中删除 Key：变为未配置，不再发请求。
        write_settings_file(&project_path, "{}");
        assert!(!source.is_configured());
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert_eq!(mock.request_count(), 2);
        let status = source.config_status();
        assert!(!status.configured);
        assert!(status.config_error.is_none());

        // 5) 删除整个 settings 文件同样立即变为未配置。
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_FOFA_KEY_BEFORE_DELETE"),
        );
        assert!(source.is_configured());
        std::fs::remove_file(&project_path).unwrap();
        assert!(!source.is_configured());
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert_eq!(mock.request_count(), 2);
    }

    #[tokio::test]
    async fn corrupted_config_falls_back_to_last_good_key_with_explanation() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["api.example.com"]}"#)).await;
        let dir = TempDir::new("fofa-hot-corrupt");
        let (settings, project_path) = hot_settings_source(&dir);
        let source = FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            mock.base.clone(),
            mock.base.clone(),
        );
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_FOFA_KEY_GOOD"),
        );
        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert!(hits[0].config_warning.is_none());
        assert_eq!(mock.request_count(), 1);

        // 文件正在写入 / 内容不完整 / 非法 JSON：沿用上一次成功读取的 Key，并返回说明。
        write_settings_file(&project_path, r#"{"fofa_key": "PLACEHOLDER_FOFA_KEY_PARTIAL"#);
        let status = source.config_status();
        assert!(status.configured);
        let warning = status.config_error.expect("config error explanation");
        assert!(warning.contains("配置读取失败"), "{warning}");
        assert!(warning.contains("已沿用上一次成功读取的值"), "{warning}");
        assert!(!warning.contains("PLACEHOLDER"), "{warning}");

        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(mock.request_count(), 2);
        assert_eq!(
            mock.requests()[1].query_value("key"),
            Some("PLACEHOLDER_FOFA_KEY_GOOD")
        );
        let hit_warning = hits[0].config_warning.clone().expect("hit carries config warning");
        assert!(hit_warning.contains("配置读取失败"), "{hit_warning}");
        assert!(!hit_warning.contains("PLACEHOLDER"), "{hit_warning}");

        // 修复配置后新值立即生效，读取失败说明消失。
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_FOFA_KEY_FIXED"),
        );
        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(mock.request_count(), 3);
        assert_eq!(
            mock.requests()[2].query_value("key"),
            Some("PLACEHOLDER_FOFA_KEY_FIXED")
        );
        assert!(hits[0].config_warning.is_none());
        assert!(source.config_status().config_error.is_none());

        // 查询出错时错误消息同样附带配置读取失败说明，且不含 Key。
        let failing = start_mock(|_| MockReply::status(500, "down")).await;
        let failing_source = FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            failing.base.clone(),
            failing.base.clone(),
        );
        write_settings_file(&project_path, "{not valid json");
        let err = failing_source.query_domain("example.com", &ctx).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("配置读取失败"), "{msg}");
        assert!(msg.contains("已沿用上一次成功读取的值"), "{msg}");
        assert!(!msg.contains("PLACEHOLDER"), "{msg}");
        assert_eq!(
            failing.requests()[0].query_value("key"),
            Some("PLACEHOLDER_FOFA_KEY_FIXED")
        );
    }

    #[tokio::test]
    async fn corrupted_config_without_previous_value_returns_config_load_error() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["api.example.com"]}"#)).await;
        let dir = TempDir::new("fofa-hot-corrupt-nocache");
        let (settings, project_path) = hot_settings_source(&dir);
        let source = FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            mock.base.clone(),
            mock.base.clone(),
        );
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        write_settings_file(&project_path, r#"{"fofa_key": "PLACEHOLDER_SECRET_PARTIAL"#);
        assert!(!source.is_configured());
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::ConfigLoad { .. }));
        let msg = err.to_string();
        assert!(msg.contains("配置读取失败"), "{msg}");
        assert!(msg.contains("没有可沿用的历史配置"), "{msg}");
        assert!(!msg.contains("PLACEHOLDER"), "{msg}");
        assert_eq!(mock.request_count(), 0);
        let status = source.config_status();
        assert!(!status.configured);
        assert!(status
            .config_error
            .as_deref()
            .is_some_and(|e| e.contains("配置读取失败")));
    }

    #[tokio::test]
    async fn dynamic_settings_follow_user_project_env_merge_rules() {
        let mock = start_mock(|_| MockReply::json(r#"{"error":false,"results":["api.example.com"]}"#)).await;
        let dir = TempDir::new("fofa-hot-merge");
        let user_path = dir.path().join("user-settings.json");
        let project_path = dir.path().join("project-settings.json");
        write_settings_file(
            &user_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_USER_KEY"),
        );
        write_settings_file(
            &project_path,
            &settings_json_with_key("fofa_key", "PLACEHOLDER_PROJECT_KEY"),
        );
        let settings = Arc::new(
            crate::assets::ce_sources::CeSettingsSource::new(dir.path())
                .with_user_settings_path(&user_path)
                .with_project_settings_path(&project_path)
                .with_env_map(HashMap::new()),
        );
        let source = FofaSource::from_settings_with_endpoints(
            Arc::clone(&settings),
            mock.base.clone(),
            mock.base.clone(),
        );
        let policy = local_policy();
        let ctx = ctx_with(&policy, None);

        // 项目本地配置覆盖用户配置。
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(
            mock.requests()[0].query_value("key"),
            Some("PLACEHOLDER_PROJECT_KEY")
        );

        // 删掉项目配置中的 Key 后回退到用户配置。
        write_settings_file(&project_path, "{}");
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(
            mock.requests()[1].query_value("key"),
            Some("PLACEHOLDER_USER_KEY")
        );

        // 环境变量覆盖 settings。
        let mut env = HashMap::new();
        env.insert("OXSY_FOFA_KEY".to_string(), "PLACEHOLDER_ENV_KEY".to_string());
        let env_settings = Arc::new(
            crate::assets::ce_sources::CeSettingsSource::new(dir.path())
                .with_user_settings_path(&user_path)
                .with_project_settings_path(&project_path)
                .with_env_map(env),
        );
        let env_source = FofaSource::from_settings_with_endpoints(
            env_settings,
            mock.base.clone(),
            mock.base.clone(),
        );
        env_source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(
            mock.requests()[2].query_value("key"),
            Some("PLACEHOLDER_ENV_KEY")
        );
    }
}
