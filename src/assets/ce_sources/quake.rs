//! 360 Quake 适配器（官方地址 `https://quake.360.net`）。
//!
//! - 查询接口 `POST /api/v3/search/quake_service`，凭证放在请求头 `X-QuakeToken`；
//! - 查询语法使用 `domain:"..." OR cert:"..."`（公开语法；未经真实账号验证）；
//! - 只提取域名/主机名、IP 与标题，不保存端口信息，也不在请求里指定端口字段；
//! - 错误消息会抹掉可能被服务端回显的凭证。

use super::config_source::{CeKeySource, CeSettingsSource};
use super::transport::{self, TransportRequest};
use super::{
    CeDomainHit, CeError, CePlatform, CeQueryContext, CeSource, CeSourceConfigStatus,
    add_config_warning_to_error, attach_config_warning, normalize_hostname, normalize_ip,
    normalize_target_domain, with_config_warning,
};
use async_trait::async_trait;
use reqwest::Method;
use serde_json::{Value, json};
use std::sync::Arc;
use url::Url;

/// 360 Quake 查询接口地址。
pub const QUAKE_API_URL: &str = "https://quake.360.net/api/v3/search/quake_service";
/// Quake 凭证请求头名称。
pub const QUAKE_API_KEY_HEADER: &str = "X-QuakeToken";
/// Quake 官方接口主机（固定受信主机清单；仅这些主机可在项目授权范围较窄时仍被查询）。
pub const QUAKE_TRUSTED_HOSTS: &[&str] = &["quake.360.net"];
/// 单页返回数量。
const QUAKE_PAGE_SIZE: usize = 100;

/// 构造 Quake 域名收集查询语句。
pub fn build_quake_query(target_domain: &str) -> String {
    format!("domain:\"{target_domain}\" OR cert:\"{target_domain}\"")
}

/// 构造 Quake 查询请求体。
pub fn build_quake_request_body(target_domain: &str) -> Value {
    json!({
        "query": build_quake_query(target_domain),
        "start": 0,
        "size": QUAKE_PAGE_SIZE,
    })
}

/// 360 Quake 适配器。
#[derive(Debug, Clone)]
pub struct QuakeSource {
    key_source: CeKeySource,
    endpoint: String,
}

impl QuakeSource {
    /// 使用官方地址创建静态 Key 适配器。`api_key` 为空或纯空白时视为未配置。
    pub fn new(api_key: Option<String>) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            endpoint: QUAKE_API_URL.to_string(),
        }
    }

    /// 指定查询接口地址（测试使用，静态 Key）。
    pub fn with_endpoint(api_key: Option<String>, endpoint: impl Into<String>) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            endpoint: endpoint.into(),
        }
    }

    /// 动态配置版本：每次查询/状态检查时从 [`CeSettingsSource`] 重新读取当前 Key。
    pub fn from_settings(settings: Arc<CeSettingsSource>) -> Self {
        Self {
            key_source: CeKeySource::dynamic(settings),
            endpoint: QUAKE_API_URL.to_string(),
        }
    }

    /// 动态配置版本 + 指定查询接口地址（测试使用）。
    pub fn from_settings_with_endpoint(
        settings: Arc<CeSettingsSource>,
        endpoint: impl Into<String>,
    ) -> Self {
        Self {
            key_source: CeKeySource::dynamic(settings),
            endpoint: endpoint.into(),
        }
    }
}

#[async_trait]
impl CeSource for QuakeSource {
    fn platform(&self) -> CePlatform {
        CePlatform::Quake
    }

    fn is_configured(&self) -> bool {
        self.config_status().configured
    }

    fn config_status(&self) -> CeSourceConfigStatus {
        let lookup = self.key_source.lookup(CePlatform::Quake);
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
        let resolved = self
            .key_source
            .lookup(CePlatform::Quake)
            .resolve(CePlatform::Quake)?;
        let key = resolved.key;
        let secrets = resolved.secrets;
        let warning = resolved.warning;
        let domain = normalize_target_domain(target)?;
        let url = Url::parse(&self.endpoint).map_err(|e| CeError::Parse {
            platform: CePlatform::Quake,
            message: format!("Quake 接口地址无效：{e}"),
        })?;
        let headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            (QUAKE_API_KEY_HEADER.to_string(), key),
        ];
        let body = build_quake_request_body(&domain);
        let request = TransportRequest {
            method: Method::POST,
            url: url.as_str(),
            headers: &headers,
            body: Some(&body),
            policy: ctx.policy,
            scope: ctx.scope,
            trusted_hosts: QUAKE_TRUSTED_HOSTS,
            secrets: &secrets,
        };
        let resp = transport::send(request).await.map_err(|err| CeError::Http {
            platform: CePlatform::Quake,
            message: with_config_warning(err.to_string(), &warning, &secrets),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(CeError::Http {
                platform: CePlatform::Quake,
                message: with_config_warning(
                    transport::http_status_error(
                        "360 Quake",
                        url.as_str(),
                        resp.status,
                        &resp.body,
                        &secrets,
                    ),
                    &warning,
                    &secrets,
                ),
            });
        }
        match parse_quake_response(&resp.body, &secrets) {
            Ok(mut hits) => {
                attach_config_warning(&mut hits, &warning);
                Ok(hits)
            }
            Err(err) => Err(add_config_warning_to_error(err, &warning, &secrets)),
        }
    }
}

/// 解析 Quake `quake_service` 响应。只取 `domain` / `hostname` 域名、`ip` 与 `title`，
/// 忽略响应中的端口等字段。
pub fn parse_quake_response(body: &str, secrets: &[String]) -> Result<Vec<CeDomainHit>, CeError> {
    let value: Value = serde_json::from_str(body).map_err(|e| CeError::Parse {
        platform: CePlatform::Quake,
        message: transport::scrub_text(&format!("响应不是合法 JSON：{e}"), secrets),
    })?;
    let code = value
        .get("code")
        .and_then(|c| c.as_i64().or_else(|| c.as_str().and_then(|s| s.trim().parse::<i64>().ok())));
    if let Some(code) = code {
        if code != 0 {
            let raw_msg = ["message", "msg"]
                .iter()
                .find_map(|k| value.get(*k).and_then(Value::as_str))
                .unwrap_or("未知错误");
            return Err(CeError::Api {
                platform: CePlatform::Quake,
                message: transport::scrub_text(&format!("code {code}: {raw_msg}"), secrets),
            });
        }
    } else if value.get("data").is_none() {
        return Err(CeError::Parse {
            platform: CePlatform::Quake,
            message: "响应缺少 code 与 data 字段".to_string(),
        });
    }
    let items = value
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut hits: Vec<CeDomainHit> = Vec::new();
    for item in &items {
        let Some(map) = item.as_object() else { continue };
        let mut domains: Vec<String> = Vec::new();
        for key in ["domain", "hostname"] {
            match map.get(key) {
                Some(Value::String(raw)) => {
                    if let Some(domain) = normalize_hostname(raw) {
                        domains.push(domain);
                    }
                }
                Some(Value::Array(values)) => {
                    for raw in values.iter().filter_map(Value::as_str) {
                        if let Some(domain) = normalize_hostname(raw) {
                            domains.push(domain);
                        }
                    }
                }
                _ => {}
            }
        }
        let ip = map
            .get("ip")
            .and_then(Value::as_str)
            .and_then(normalize_ip);
        let title = map
            .get("title")
            .and_then(Value::as_str)
            .or_else(|| {
                map.get("service")
                    .and_then(|s| s.get("http"))
                    .and_then(|h| h.get("title"))
                    .and_then(Value::as_str)
            })
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(200).collect::<String>());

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
                    platform: CePlatform::Quake,
                    config_warning: None,
                });
            }
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::testing::TempDir;
    use crate::assets::ce_sources::test_support::{
        hot_settings_source, local_policy, settings_json_with_key, start_mock, write_settings_file,
        MockReply,
    };

    const TEST_KEY: &str = "TEST_QUAKE_KEY_PLACEHOLDER";

    #[test]
    fn query_builder_and_body() {
        assert_eq!(
            build_quake_query("example.com"),
            "domain:\"example.com\" OR cert:\"example.com\""
        );
        let body = build_quake_request_body("example.com");
        assert_eq!(body["query"], "domain:\"example.com\" OR cert:\"example.com\"");
        assert_eq!(body["start"], 0);
        assert_eq!(body["size"], 100);
        assert!(body.get("port").is_none());
    }

    #[test]
    fn parses_domains_and_ignores_ports() {
        let body = r#"{
            "code": 0,
            "message": "success",
            "data": [
                {"ip": "93.184.216.34", "port": 8443, "domain": "example.com", "hostname": "www.example.com", "title": "Example"},
                {"ip": "93.184.216.35", "port": 443, "hostname": ["api.example.com", "api2.example.com"]},
                {"ip": "not-an-ip", "port": 80, "domain": "skip-invalid.example"}
            ]
        }"#;
        let hits = parse_quake_response(body, &[]).unwrap();
        let domains: Vec<&str> = hits.iter().map(|h| h.domain.as_str()).collect();
        assert_eq!(
            domains,
            vec!["example.com", "www.example.com", "api.example.com", "api2.example.com", "skip-invalid.example"]
        );
        assert_eq!(hits[0].ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(hits[0].title.as_deref(), Some("Example"));
        for hit in &hits {
            assert!(!hit.domain.contains("8443"));
            assert!(!hit.domain.contains("443"));
        }
    }

    #[test]
    fn parses_error_code_and_scrubs_secret() {
        let body = format!(
            r#"{{"code":401,"message":"invalid token {TEST_KEY}"}}"#
        );
        let err = parse_quake_response(&body, &[TEST_KEY.to_string()]).unwrap_err();
        assert!(matches!(err, CeError::Api { .. }));
        assert!(err.to_string().contains("401"));
        assert!(!err.to_string().contains(TEST_KEY));
    }

    #[tokio::test]
    async fn post_request_uses_header_and_parses_response() {
        let mock = start_mock(|req| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/api/v3/search/quake_service");
            assert_eq!(req.header(QUAKE_API_KEY_HEADER), Some(TEST_KEY));
            let body: Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(body["query"], "domain:\"example.com\" OR cert:\"example.com\"");
            MockReply::json(
                r#"{"code":0,"data":[{"ip":"93.184.216.34","port":443,"domain":"example.com","hostname":"sub.example.com","title":"Sub"}]}"#,
            )
        })
        .await;
        let source = QuakeSource::with_endpoint(Some(TEST_KEY.into()), format!("{}/api/v3/search/quake_service", mock.base));
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|h| h.domain == "sub.example.com"));
        assert_eq!(mock.request_count(), 1);
        // 凭证只在请求头中，不出现在 URL 查询串里。
        assert!(mock.requests()[0].query.is_empty());
    }

    #[tokio::test]
    async fn unconfigured_and_policy_blocked_send_no_request() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":0,"data":[]}"#)).await;
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);

        let unconfigured = QuakeSource::with_endpoint(None, format!("{}/api/v3/search/quake_service", mock.base));
        let err = unconfigured.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert!(err.to_string().contains("quake_key"));
        assert_eq!(mock.request_count(), 0);

        let strict_policy = crate::browser::policy::BrowserPolicyConfig::default();
        let strict_ctx = CeQueryContext::new(&strict_policy, None);
        let configured = QuakeSource::with_endpoint(Some(TEST_KEY.into()), format!("{}/api/v3/search/quake_service", mock.base));
        let err = configured.query_domain("example.com", &strict_ctx).await.unwrap_err();
        assert!(err.to_string().contains("blocked by policy"), "{err}");
        assert_eq!(mock.request_count(), 0);
    }

    #[tokio::test]
    async fn dynamic_key_modify_and_delete_take_effect() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":0,"data":[{"domain":"a.example.com"}]}"#)).await;
        let dir = TempDir::new("quake-hot-key");
        let (settings, project_path) = hot_settings_source(&dir);
        let endpoint = format!("{}/api/v3/search/quake_service", mock.base);
        let source = QuakeSource::from_settings_with_endpoint(Arc::clone(&settings), endpoint);
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);

        assert!(!source.is_configured());
        assert!(matches!(
            source.query_domain("example.com", &ctx).await.unwrap_err(),
            CeError::NotConfigured { .. }
        ));
        assert_eq!(mock.request_count(), 0);

        write_settings_file(
            &project_path,
            &settings_json_with_key("quake_key", "PLACEHOLDER_QUAKE_KEY_A"),
        );
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(
            mock.requests()[0].header(QUAKE_API_KEY_HEADER),
            Some("PLACEHOLDER_QUAKE_KEY_A")
        );

        write_settings_file(
            &project_path,
            &settings_json_with_key("quake_key", "PLACEHOLDER_QUAKE_KEY_B"),
        );
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(
            mock.requests()[1].header(QUAKE_API_KEY_HEADER),
            Some("PLACEHOLDER_QUAKE_KEY_B")
        );

        write_settings_file(&project_path, "{}");
        assert!(!source.is_configured());
        assert!(matches!(
            source.query_domain("example.com", &ctx).await.unwrap_err(),
            CeError::NotConfigured { .. }
        ));
        assert_eq!(mock.request_count(), 2);
    }
}
