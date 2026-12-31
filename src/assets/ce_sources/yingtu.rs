//! 鹰图（Hunter）适配器 —— 奇安信网络空间测绘平台（https://hunter.qianxin.com/）。
//!
//! 接口规格按平台官方「API说明文档/语法查询接口」实现（`/openApi/search`，GET）：
//! - 接口地址：`https://hunter.qianxin.com/openApi/search`；
//! - 参数：`api-key`（凭证，配置字段沿用 `yingtu_key`，对应 Hunter 的 api-key）、
//!   `search`（符合 RFC 4648 的 base64url 编码搜索语法）、`page`、`page_size`、
//!   `is_web`（1=web 资产）、`fields`（只请求域名相关字段：`domain,url,ip,web_title`）；
//! - 查询语法：`domain.suffix="..."`（主域/子域）与 `cert.subject="..."`（证书使用者），
//!   只使用域名和证书相关语法，不查端口信息；
//! - 响应：`{ code: 200, message: "success", data: { total, arr: [...] } }`，
//!   错误响应 `{ code: 4xx, message, data: null }`；
//! - 平台规则（官方帮助中心）：单次检索最多返回 10,000 条；语法检索会消耗账号积分/权益积分
//!   （响应 `data.consume_quota` / `data.rest_quota` 会给出本次消耗与剩余）；
//! - 只提取域名/主机名、IP 与标题，不保存端口信息；错误消息会抹掉可能被回显的凭证。

use super::config_source::{CeKeySource, CeSettingsSource};
use super::transport::{self, TransportRequest};
use super::{
    CeDomainHit, CeError, CePlatform, CeQueryContext, CeSource, CeSourceConfigStatus,
    add_config_warning_to_error, attach_config_warning, normalize_hostname, normalize_ip,
    normalize_target_domain, with_config_warning,
};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE;
use reqwest::Method;
use serde_json::Value;
use std::sync::Arc;
use url::Url;

/// 鹰图（Hunter）接口规格（官方 `/openApi/search` 参数与地址集中在此处）。
#[derive(Debug, Clone, Copy)]
pub struct YingtuApiSpec {
    /// 默认接口基地址。
    pub default_base_url: &'static str,
    /// 查询接口路径。
    pub search_path: &'static str,
    /// 凭证查询参数名（Hunter 官方为 `api-key`；配置字段仍为 `yingtu_key`）。
    pub api_key_query_param: &'static str,
    /// 查询语句参数名。
    pub query_query_param: &'static str,
    /// 查询语句参数是否为 base64url（RFC 4648）编码。
    pub query_is_base64: bool,
    /// 页码参数名。
    pub page_query_param: &'static str,
    /// 每页数量参数名。
    pub page_size_query_param: &'static str,
    /// 每页数量。
    pub page_size: usize,
    /// 资产类型参数名（`is_web`）。
    pub is_web_query_param: &'static str,
    /// 资产类型值：1 表示 web 资产。
    pub is_web_value: &'static str,
    /// 返回字段参数名（`fields`）。
    pub fields_query_param: &'static str,
    /// 只请求域名相关字段，不请求端口字段。
    pub fields_value: &'static str,
    /// 成功响应码（Hunter 官方为 200）。
    pub success_code: i64,
}

/// 鹰图（Hunter）官方接口主机（固定受信主机清单；仅这些主机可在项目授权范围较窄时仍被查询）。
pub const YINGTU_TRUSTED_HOSTS: &[&str] = &["hunter.qianxin.com"];

/// 鹰图（Hunter）接口规格常量。
pub const YINGTU_API_SPEC: YingtuApiSpec = YingtuApiSpec {
    default_base_url: "https://hunter.qianxin.com",
    search_path: "/openApi/search",
    api_key_query_param: "api-key",
    query_query_param: "search",
    query_is_base64: true,
    page_query_param: "page",
    page_size_query_param: "page_size",
    page_size: 100,
    is_web_query_param: "is_web",
    is_web_value: "1",
    fields_query_param: "fields",
    fields_value: "domain,url,ip,web_title",
    success_code: 200,
};

/// 构造鹰图（Hunter）域名收集查询语句：只使用域名与证书相关语法，不包含端口条件。
pub fn build_yingtu_query(target_domain: &str) -> String {
    format!("domain.suffix=\"{target_domain}\" || cert.subject=\"{target_domain}\"")
}

/// 鹰图占位适配器。
#[derive(Debug, Clone)]
pub struct YingtuSource {
    key_source: CeKeySource,
    base_url: String,
}

impl YingtuSource {
    /// 使用占位默认地址创建静态 Key 适配器。`api_key` 为空或纯空白时视为未配置。
    pub fn new(api_key: Option<String>) -> Self {
        Self {
            key_source: CeKeySource::from_static_key(api_key),
            base_url: YINGTU_API_SPEC.default_base_url.to_string(),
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
            base_url: YINGTU_API_SPEC.default_base_url.to_string(),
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

fn build_yingtu_url(base_url: &str, api_key: &str, encoded_query: &str) -> Result<String, CeError> {
    let full = format!("{}{}", base_url.trim_end_matches('/'), YINGTU_API_SPEC.search_path);
    let mut url = Url::parse(&full).map_err(|e| CeError::Parse {
        platform: CePlatform::Yingtu,
        message: format!("鹰图（Hunter）接口地址无效：{e}"),
    })?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair(YINGTU_API_SPEC.api_key_query_param, api_key);
        pairs.append_pair(YINGTU_API_SPEC.query_query_param, encoded_query);
        pairs.append_pair(YINGTU_API_SPEC.page_query_param, "1");
        pairs.append_pair(
            YINGTU_API_SPEC.page_size_query_param,
            &YINGTU_API_SPEC.page_size.to_string(),
        );
        pairs.append_pair(
            YINGTU_API_SPEC.is_web_query_param,
            YINGTU_API_SPEC.is_web_value,
        );
        pairs.append_pair(
            YINGTU_API_SPEC.fields_query_param,
            YINGTU_API_SPEC.fields_value,
        );
    }
    Ok(url.into())
}

#[async_trait]
impl CeSource for YingtuSource {
    fn platform(&self) -> CePlatform {
        CePlatform::Yingtu
    }

    fn is_configured(&self) -> bool {
        self.config_status().configured
    }

    fn config_status(&self) -> CeSourceConfigStatus {
        let lookup = self.key_source.lookup(CePlatform::Yingtu);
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
            .lookup(CePlatform::Yingtu)
            .resolve(CePlatform::Yingtu)?;
        let key = resolved.key;
        let secrets = resolved.secrets;
        let warning = resolved.warning;
        let domain = normalize_target_domain(target)?;
        let query = build_yingtu_query(&domain);
        let encoded = if YINGTU_API_SPEC.query_is_base64 {
            URL_SAFE.encode(query.as_bytes())
        } else {
            query
        };
        let url = build_yingtu_url(&self.base_url, &key, &encoded)
            .map_err(|err| add_config_warning_to_error(err, &warning, &secrets))?;
        let headers = vec![("Accept".to_string(), "application/json".to_string())];
        let request = TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: ctx.policy,
            scope: ctx.scope,
            trusted_hosts: YINGTU_TRUSTED_HOSTS,
            secrets: &secrets,
        };
        let resp = transport::send(request).await.map_err(|err| CeError::Http {
            platform: CePlatform::Yingtu,
            message: with_config_warning(err.to_string(), &warning, &secrets),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(CeError::Http {
                platform: CePlatform::Yingtu,
                message: with_config_warning(
                    transport::http_status_error(
                        "鹰图（Hunter）",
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
        match parse_yingtu_response(&resp.body, &secrets) {
            Ok(mut hits) => {
                attach_config_warning(&mut hits, &warning);
                Ok(hits)
            }
            Err(err) => Err(add_config_warning_to_error(err, &warning, &secrets)),
        }
    }
}

/// 判断 Hunter 错误是否表示积分/额度不足（需停止任务）。
fn is_hunter_quota_exhausted(message: &str) -> bool {
    let has_quota_word = ["积分", "权益", "额度", "配额"]
        .iter()
        .any(|m| message.contains(m));
    let has_exhausted_word = ["不足", "用完", "耗尽", "过期", "清零", "无法检索", "上限"]
        .iter()
        .any(|m| message.contains(m));
    has_quota_word && has_exhausted_word
}

/// 解析鹰图（Hunter）`/openApi/search` 响应：
/// `{ code: 200, message: "success", data: { total, arr: [...], consume_quota, rest_quota } }`。
/// 只提取域名/主机名、IP 与标题，忽略端口字段。
pub fn parse_yingtu_response(body: &str, secrets: &[String]) -> Result<Vec<CeDomainHit>, CeError> {
    let value: Value = serde_json::from_str(body).map_err(|e| CeError::Parse {
        platform: CePlatform::Yingtu,
        message: transport::scrub_text(&format!("响应不是合法 JSON：{e}"), secrets),
    })?;
    let code = value
        .get("code")
        .and_then(|c| c.as_i64().or_else(|| c.as_str().and_then(|s| s.trim().parse::<i64>().ok())));
    if let Some(code) = code {
        if code != YINGTU_API_SPEC.success_code && code != 0 {
            let raw_msg = ["message", "msg"]
                .iter()
                .find_map(|k| value.get(*k).and_then(Value::as_str))
                .unwrap_or("未知错误");
            let message = transport::scrub_text(&format!("code {code}: {raw_msg}"), secrets);
            if is_hunter_quota_exhausted(&message) {
                return Err(CeError::QuotaExhausted {
                    platform: CePlatform::Yingtu,
                    message,
                });
            }
            return Err(CeError::Api {
                platform: CePlatform::Yingtu,
                message,
            });
        }
    } else if value.get("data").is_none() {
        return Err(CeError::Parse {
            platform: CePlatform::Yingtu,
            message: "响应缺少 code 与 data 字段".to_string(),
        });
    }

    let items = value
        .get("data")
        .and_then(|d| d.get("arr"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut hits: Vec<CeDomainHit> = Vec::new();
    for item in &items {
        let Some(map) = item.as_object() else { continue };
        let mut domains: Vec<String> = Vec::new();
        for key in ["domain", "url", "host", "hostname"] {
            if let Some(raw) = map.get(key).and_then(Value::as_str)
                && let Some(domain) = normalize_hostname(raw)
            {
                domains.push(domain);
            }
        }
        let ip = map.get("ip").and_then(Value::as_str).and_then(normalize_ip);
        let title = ["web_title", "title"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_str))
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
                    platform: CePlatform::Yingtu,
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

    const TEST_KEY: &str = "TEST_YINGTU_KEY_PLACEHOLDER";

    #[test]
    fn hunter_query_and_parse() {
        assert_eq!(
            build_yingtu_query("example.com"),
            "domain.suffix=\"example.com\" || cert.subject=\"example.com\""
        );
        // domain 收集不使用端口相关语法/参数。
        assert!(!build_yingtu_query("example.com").contains("port"));
        assert!(!YINGTU_API_SPEC.fields_value.contains("port"));
        let body = r#"{
            "code": 200,
            "message": "success",
            "data": {
                "account_type": "个人账号",
                "total": 2,
                "time": 1,
                "arr": [
                    {"port": 8443, "url": "https://api.example.com:8443/login", "domain": "api.example.com", "ip": "93.184.216.34", "web_title": "API"},
                    {"port": 8080, "url": "http://other.test:8080/", "ip": "1.2.3.4", "web_title": "Other"}
                ],
                "consume_quota": "消耗权益积分：1",
                "rest_quota": "剩余权益积分：499"
            }
        }"#;
        let hits = parse_yingtu_response(body, &[]).unwrap();
        let domains: Vec<&str> = hits.iter().map(|h| h.domain.as_str()).collect();
        assert_eq!(domains, vec!["api.example.com", "other.test"]);
        assert_eq!(hits[0].ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(hits[0].title.as_deref(), Some("API"));
        for hit in &hits {
            assert!(!hit.domain.contains(':'));
        }
    }

    #[test]
    fn hunter_error_code_scrubs_secret_and_detects_quota() {
        let body = format!(r#"{{"code":401,"message":"bad {TEST_KEY}"}}"#);
        let err = parse_yingtu_response(&body, &[TEST_KEY.to_string()]).unwrap_err();
        assert!(matches!(err, CeError::Api { .. }));
        assert!(!err.to_string().contains(TEST_KEY));

        let quota = parse_yingtu_response(
            r#"{"code":400,"message":"权益积分不足，无法继续检索","data":null}"#,
            &[],
        )
        .unwrap_err();
        assert!(matches!(quota, CeError::QuotaExhausted { .. }));
        assert!(quota.stops_task());
    }

    #[tokio::test]
    async fn hunter_request_shape() {
        let mock = start_mock(|req| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/openApi/search");
            assert_eq!(req.query_value("api-key"), Some(TEST_KEY));
            let encoded = req.query_value("search").unwrap();
            let decoded = String::from_utf8(URL_SAFE.decode(encoded).unwrap()).unwrap();
            assert_eq!(
                decoded,
                "domain.suffix=\"example.com\" || cert.subject=\"example.com\""
            );
            assert_eq!(req.query_value("page"), Some("1"));
            assert_eq!(req.query_value("page_size"), Some("100"));
            assert_eq!(req.query_value("is_web"), Some("1"));
            assert_eq!(req.query_value("fields"), Some("domain,url,ip,web_title"));
            assert!(req.query_value("fields").unwrap().split(',').all(|f| f != "port"));
            MockReply::json(
                r#"{"code":200,"message":"success","data":{"total":1,"arr":[{"port":443,"url":"https://a.example.com:443","domain":"a.example.com","web_title":"A"}]}}"#,
            )
        })
        .await;
        let source = YingtuSource::with_base_url(Some(TEST_KEY.into()), mock.base.clone());
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].domain, "a.example.com");
        assert_eq!(mock.request_count(), 1);
        // 请求参数里不包含端口条件。
        assert!(!mock.requests()[0].query.iter().any(|(k, _)| k == "port"));
    }

    #[tokio::test]
    async fn hunter_dynamic_key_add_modify_delete() {
        let mock = start_mock(|req| {
            let key = req.query_value("api-key").unwrap_or("").to_string();
            MockReply::json(format!(
                r#"{{"code":200,"message":"success","data":{{"arr":[{{"domain":"{key}.example.com"}}]}}}}"#
            ))
        })
        .await;
        let dir = TempDir::new("yingtu-hot-key");
        let (settings, project_path) = hot_settings_source(&dir);
        let source = YingtuSource::from_settings_with_base_url(Arc::clone(&settings), mock.base.clone());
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
            &settings_json_with_key("yingtu_key", "PLACEHOLDER_HUNTER_KEY_A"),
        );
        let hits = source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(hits[0].domain, "placeholder_hunter_key_a.example.com");
        assert_eq!(
            mock.requests()[0].query_value("api-key"),
            Some("PLACEHOLDER_HUNTER_KEY_A")
        );

        write_settings_file(
            &project_path,
            &settings_json_with_key("yingtu_key", "PLACEHOLDER_HUNTER_KEY_B"),
        );
        source.query_domain("example.com", &ctx).await.unwrap();
        assert_eq!(
            mock.requests()[1].query_value("api-key"),
            Some("PLACEHOLDER_HUNTER_KEY_B")
        );

        write_settings_file(&project_path, "{}");
        assert!(!source.is_configured());
        assert!(matches!(
            source.query_domain("example.com", &ctx).await.unwrap_err(),
            CeError::NotConfigured { .. }
        ));
        assert_eq!(mock.request_count(), 2);
    }

    #[tokio::test]
    async fn hunter_unconfigured_sends_no_request() {
        let mock = start_mock(|_| MockReply::json(r#"{"code":200,"data":{"arr":[]}}"#)).await;
        let source = YingtuSource::with_base_url(None, mock.base.clone());
        let policy = local_policy();
        let ctx = CeQueryContext::new(&policy, None);
        let err = source.query_domain("example.com", &ctx).await.unwrap_err();
        assert!(matches!(err, CeError::NotConfigured { .. }));
        assert!(err.to_string().contains("yingtu_key"));
        assert_eq!(mock.request_count(), 0);
    }
}
