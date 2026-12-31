//! Shodan 适配器。
//!
//! 只使用 Shodan 的域名 DNS 接口 `GET /dns/domain/{domain}`（返回该域名的子域名与解析记录），
//! 不调用主机搜索接口，因此不会查询或保存端口信息。
//!
//! - 接口地址 `https://api.shodan.io`，凭证放在查询参数 `key`；
//! - 只提取域名/子域名与 A/AAAA 记录的 IP 辅助线索；
//! - 错误消息会抹掉凭证。

use super::config_source::{CeKeySource, CeSettingsSource};
use super::transport::{self, TransportRequest};
use super::{
    CeDomainHit, CeError, CePlatform, CeQueryContext, CeSource, CeSourceConfigStatus,
    add_config_warning_to_error, attach_config_warning, normalize_hostname, normalize_ip,
    normalize_target_domain, with_config_warning,
};
use async_trait::async_trait;
use reqwest::Method;
use serde_json::Value;
use std::sync::Arc;
use url::Url;

/// Shodan API 默认基地址。
pub const SHODAN_API_BASE_URL: &str = "https://api.shodan.io";
/// Shodan 官方接口主机（固定受信主机清单；仅这些主机可在项目授权范围较窄时仍被查询）。
pub const SHODAN_TRUSTED_HOSTS: &[&str] = &["api.shodan.io"];

/// 构造 Shodan 域名 DNS 接口地址。
pub fn build_shodan_dns_url(
    base: &str,
    target_domain: &str,
    api_key: &str,
) -> Result<String, CeError> {
    let mut url = Url::parse(base.trim_end_matches('/')).map_err(|e| CeError::Parse {
        platform: CePlatform::Shodan,
        message: format!("Shodan 接口地址无效：{e}"),
    })?;
    {
        let mut segments = url.path_segments_mut().map_err(|_| CeError::Parse {
            platform: CePlatform::Shodan,
            message: "Shodan 接口地址不支持路径拼接".to_string(),
        })?;
        segments.pop_if_empty();
        segments.push("dns");
        segments.push("domain");
        segments.push(target_domain);
    }
    url.query_pairs_mut().append_pair("key", api_key);
    Ok(url.into())
}

/// Shodan 适配器。
#[derive(Debug, Clone)]
pub struct ShodanSource {
    key_source: CeKeySource,
    base_url: String,
}

impl ShodanSource {
    /// 使用默认官方地址创建静态 Key 适配器。`api_key` 为空或纯空白时视为未配置。
    pub fn new(api_key: Option<String>) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            base_url: SHODAN_API_BASE_URL.to_string(),
        }
    }

    /// 指定接口基地址（测试使用，静态 Key）。
    pub fn with_base_url(api_key: Option<String>, base_url: impl Into<String>) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            base_url: base_url.into(),
        }
    }

    /// 动态配置版本：每次查询/状态检查时从 [`CeSettingsSource`] 重新读取当前 Key。
    pub fn from_settings(settings: Arc<CeSettingsSource>) -> Self {
        Self {
            key_source: CeKeySource::dynamic(settings),
            base_url: SHODAN_API_BASE_URL.to_string(),
        }
    }

    /// 动态配置版本 + 指定接口基地址（测试使用）。
    pub fn from_settings_with_base_url(
        settings: Arc<CeSettingsSource>,
        base_url: impl Into<String>,
    ) -> Self {
        Self {
            key_source: CeKeySource::dynamic(settings),
            base_url: base_url.into(),
        }
    }
}

#[async_trait]
impl CeSource for ShodanSource {
    fn platform(&self) -> CePlatform {
        CePlatform::Shodan
    }

    fn is_configured(&self) -> bool {
        self.config_status().configured
    }

    fn config_status(&self) -> CeSourceConfigStatus {
        let lookup = self.key_source.lookup(CePlatform::Shodan);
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
            .lookup(CePlatform::Shodan)
            .resolve(CePlatform::Shodan)?;
        let key = resolved.key;
        let secrets = resolved.secrets;
        let warning = resolved.warning;
        let domain = normalize_target_domain(target)?;
        let url = build_shodan_dns_url(&self.base_url, &domain, &key)
            .map_err(|err| add_config_warning_to_error(err, &warning, &secrets))?;
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let request = TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: ctx.policy,
            scope: ctx.scope,
            trusted_hosts: SHODAN_TRUSTED_HOSTS,
            secrets: &secrets,
        };
        let resp = transport::send(request).await.map_err(|err| CeError::Http {
            platform: CePlatform::Shodan,
            message: with_config_warning(err.to_string(), &warning, &secrets),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(CeError::Http {
                platform: CePlatform::Shodan,
                message: with_config_warning(
                    transport::http_status_error(
                        "Shodan",
                        &url,
                        resp.status,
                        &resp.body,
                        &secrets,
                    ),
                    &warning,
                    &secrets,
                ),
            });
        }
        match parse_shodan_response(&resp.body, &domain, &secrets) {
            Ok(mut hits) => {
                attach_config_warning(&mut hits, &warning);
                Ok(hits)
            }
            Err(err) => Err(add_config_warning_to_error(err, &warning, &secrets)),
        }
    }
}

/// 解析 Shodan `/dns/domain/{domain}` 响应。
pub fn parse_shodan_response(
    body: &str,
    target_domain: &str,
    secrets: &[String],
) -> Result<Vec<CeDomainHit>, CeError> {
    let value: Value = serde_json::from_str(body).map_err(|e| CeError::Parse {
        platform: CePlatform::Shodan,
        message: transport::scrub_text(&format!("响应不是合法 JSON：{e}"), secrets),
    })?;
    if let Some(err) = value.get("error").and_then(Value::as_str)
        && !err.trim().is_empty()
    {
        return Err(CeError::Api {
            platform: CePlatform::Shodan,
            message: transport::scrub_text(err, secrets),
        });
    }
    let root = value
        .get("domain")
        .and_then(Value::as_str)
        .and_then(normalize_hostname)
        .or_else(|| normalize_hostname(target_domain))
        .ok_or_else(|| CeError::Parse {
            platform: CePlatform::Shodan,
            message: "响应缺少 domain 字段".to_string(),
        })?;

    let mut hits: Vec<CeDomainHit> = Vec::new();
    let push_hit = |hits: &mut Vec<CeDomainHit>, domain: String, ip: Option<&str>| {
        if let Some(existing) = hits.iter_mut().find(|h| h.domain == domain) {
            if existing.ip.is_none() {
                existing.ip = ip.map(str::to_string);
            }
        } else {
            hits.push(CeDomainHit {
                domain,
                ip: ip.map(str::to_string),
                title: None,
                platform: CePlatform::Shodan,
                config_warning: None,
            });
        }
    };

    // 根域名本身。
    push_hit(&mut hits, root.clone(), None);

    // 子域名列表。
    if let Some(subdomains) = value.get("subdomains").and_then(Value::as_array) {
        for sub in subdomains.iter().filter_map(Value::as_str) {
            let full = format!("{}.{root}", sub.trim().trim_end_matches('.'));
            if let Some(domain) = normalize_hostname(&full) {
                push_hit(&mut hits, domain, None);
            }
        }
    }

    // DNS 记录：只使用 subdomain 与 A/AAAA 的 IP，忽略端口类字段。
    if let Some(data) = value.get("data").and_then(Value::as_array) {
        for record in data {
            let Some(map) = record.as_object() else { continue };
            let sub = map.get("subdomain").and_then(Value::as_str).unwrap_or("").trim();
            let host = if sub.is_empty() {
                root.clone()
            } else {
                match normalize_hostname(&format!("{}.{root}", sub.trim_end_matches('.'))) {
                    Some(host) => host,
                    None => continue,
                }
            };
            let record_type = map
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            let ip = if record_type == "A" || record_type == "AAAA" {
                map.get("value").and_then(Value::as_str).and_then(normalize_ip)
            } else {
                None
            };
            push_hit(&mut hits, host, ip.as_deref());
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

    const TEST_KEY: &str = "TEST_SHODAN_KEY_PLACEHOLDER";

    #[test]
    fn dns_url_contains_domain_and_key_param() {
        let url = build_shodan_dns_url(SHODAN_API_BASE_URL, "example.com", TEST_KEY).unwrap();
        assert!(url.starts_with("https://api.shodan.io/dns/domain/example.com?"));
        assert!(url.contains("key="));
        assert!(!url.contains("/shodan/host"));
    }

    #[test]
    fn parses_subdomains_and_a_records() {
        let body = r#"{
            "domain": "example.com",
            "tags": [],
            "subdomains": ["www", "mail", "api"],
            "data": [
                {"subdomain": "www", "type": "A", "value": "93.184.216.34", "last_seen": "2024-01-01"},
                {"subdomain": "", "type": "A", "value": "93.184.216.35"},
                {"subdomain": "blog", "type": "CNAME", "value": "cdn.other.net"},
                {"subdomain": "mail", "type": "MX", "value": "mx.example.org"}
            ],
            "more": false
        }"#;
        let hits = parse_shodan_response(body, "example.com", &[]).unwrap();
        let domains: Vec<&str> = hits.iter().map(|h| h.domain.as_str()).collect();
        assert_eq!(
            domains,
            vec!["example.com", "www.example.com", "mail.example.com", "api.example.com", "blog.example.com"]
        );
        let root = hits.iter().find(|h| h.domain == "example.com").unwrap();
        assert_eq!(root.ip.as_deref(), Some("93.184.216.35"));
        let www = hits.iter().find(|h| h.domain == "www.example.com").unwrap();
        assert_eq!(www.ip.as_deref(), Some("93.184.216.34"));
        for hit in &hits {
            assert!(!hit.domain.contains(':'));
        }
    }

    #[test]
    fn parses_error_and_scrubs_secret() {
        let body = format!(r#"{{"error":"Unable to query {TEST_KEY}"}}"#);
        let err = parse_shodan_response(&body, "example.com", &[TEST_KEY.to_string()]).unwrap_err();
        assert!(matches!(err, CeError::Api { .. }));
        assert!(!err.to_string().contains(TEST_KEY));
    }

    #[tokio::test]
    async fn dns_request_and_parse() {
        let mock = start_mock(|req| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/dns/domain/example.com");
            assert_eq!(req.query_value("key"), Some(TEST_KEY));
            MockReply::json(
                r#"{"domain":"example.com","subdomains":["www"],"data":[{"subdomain":"www","type":"A","value":"93.184.216.34"}]}"#,
            )
        })
        .await;
        let source = ShodanSource::with_base_url(Some(TEST_KEY.into()), mock.base.clone());
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert!(hits.iter().any(|h| h.domain == "www.example.com"));
        assert_eq!(mock.request_count(), 1);
    }

    #[tokio::test]
    async fn unconfigured_sends_no_request() {
        let mock = start_mock(|_| MockReply::json(r#"{"domain":"example.com"}"#)).await;
        let source = ShodanSource::with_base_url(Some(" ".into()), mock.base.clone());
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert!(err.to_string().contains("shodan_key"));
        assert_eq!(mock.request_count(), 0);
    }

    #[tokio::test]
    async fn dynamic_key_modify_and_delete_take_effect() {
        let mock = start_mock(|_| MockReply::json(r#"{"domain":"example.com","subdomains":["www"]}"#)).await;
        let dir = TempDir::new("shodan-hot-key");
        let (settings, project_path) = hot_settings_source(&dir);
        let source = ShodanSource::from_settings_with_base_url(Arc::clone(&settings), mock.base.clone());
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
            &settings_json_with_key("shodan_key", "PLACEHOLDER_SHODAN_KEY_A"),
        );
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(mock.requests()[0].query_value("key"), Some("PLACEHOLDER_SHODAN_KEY_A"));

        write_settings_file(
            &project_path,
            &settings_json_with_key("shodan_key", "PLACEHOLDER_SHODAN_KEY_B"),
        );
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(mock.requests()[1].query_value("key"), Some("PLACEHOLDER_SHODAN_KEY_B"));

        write_settings_file(&project_path, "{}");
        assert!(!source.is_configured());
        assert!(matches!(
            source.query_domain("example.com", &ctx).await.unwrap_err(),
            CeError::NotConfigured { .. }
        ));
        assert_eq!(mock.request_count(), 2);
    }
}
