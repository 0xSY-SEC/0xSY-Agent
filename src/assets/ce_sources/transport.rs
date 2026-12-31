//! 第三方公开数据接口的 HTTP 传输辅助（测绘平台适配器与企业信息模块共用）。
//!
//! 安全约束（对应施工方案 0.3 与 AGENTS.md 硬性约束 4）：
//! - 每个请求先过 `ScopePolicy`（`ToolContext::scope()` 的来源），再过
//!   [`crate::browser::policy::resolve_url_for_connect_async`]（URL/SSRF 策略，返回并固定
//!   已校验的解析地址）；
//! - 按施工方案 0.2，测绘平台与企业信息查询的是第三方公开数据，对授权范围外的目标域名也
//!   可以执行。因此当 `ScopePolicy` 拒绝请求、且请求主机名属于该平台固定的受信主机清单
//!   （各适配器/企业信息模块在代码中定义的官方接口主机）时放行；清单外的主机仍严格按项目
//!   授权范围校验，未授权时返回 `out of scope` 并拒绝请求；
//! - 不经过项目流量代理（`.no_proxy()`），不写入流量库；
//! - 不跟随重定向（3xx 直接报错），避免把 URL 中的凭证带到其他主机；
//! - 任何错误消息都会先去掉 URL 查询串并抹掉已知凭证值，凭证不会出现在日志或模型输出中。

use crate::browser::policy::{BrowserPolicyConfig, resolve_url_for_connect_async};
use crate::fetch::http::redact_url;
use crate::scope::ScopePolicy;
use reqwest::Method;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

/// 单个第三方接口请求的超时时间。
pub(crate) const TRANSPORT_TIMEOUT: Duration = Duration::from_secs(20);
/// 响应体大小上限（4 MiB），防止异常响应耗尽内存。
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// 传输层错误。`Display` 输出的消息已经过凭证脱敏。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransportError {
    Scope(String),
    Policy(String),
    Network(String),
    Redirect { status: u16 },
    TooLarge,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Scope(msg) => f.write_str(msg),
            TransportError::Policy(msg) => write!(f, "blocked by policy: {msg}"),
            TransportError::Network(msg) => f.write_str(msg),
            TransportError::Redirect { status } => {
                write!(f, "接口返回重定向 HTTP {status}，出于安全考虑不跟随")
            }
            TransportError::TooLarge => {
                write!(f, "响应体超过 {} 字节上限", MAX_RESPONSE_BYTES)
            }
        }
    }
}

impl std::error::Error for TransportError {}

/// 一次第三方接口请求。
pub(crate) struct TransportRequest<'a> {
    pub method: Method,
    /// 请求 URL（可能带有凭证查询参数；不会写入日志、流量库或错误消息）。
    pub url: &'a str,
    pub headers: &'a [(String, String)],
    pub body: Option<&'a serde_json::Value>,
    pub policy: &'a BrowserPolicyConfig,
    pub scope: Option<&'a ScopePolicy>,
    /// 该平台固定的受信主机清单（小写主机名，不含端口，定义在各平台适配器/企业信息模块中）。
    /// 只有请求 URL 的主机名在此清单内时，才跳过项目授权范围检查；清单外主机仍需满足项目范围。
    pub trusted_hosts: &'a [&'a str],
    /// 需要从错误消息中抹除的凭证值。
    pub secrets: &'a [String],
}

/// 一次第三方接口响应（只读取文本体，调用方负责解析）。
#[derive(Debug)]
pub(crate) struct TransportResponse {
    pub status: u16,
    pub body: String,
}

/// 发送请求并读取响应。3xx 视为错误，不跟随重定向。
pub(crate) async fn send(req: TransportRequest<'_>) -> Result<TransportResponse, TransportError> {
    let parsed = Url::parse(req.url).map_err(|e| {
        TransportError::Policy(scrub_text(
            &format!("invalid URL `{}`: {e}", redact_url(req.url)),
            req.secrets,
        ))
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(TransportError::Policy(format!(
            "scheme `{scheme}` is not allowed (only http and https are permitted)"
        )));
    }

    // 1) 授权范围硬门：先校验 ToolContext::scope()（仅固定受信主机清单可跳过）。
    if let Some(scope) = req.scope {
        if let Err(err) = check_scope(req.url, scope, req.trusted_hosts) {
            return Err(TransportError::Scope(scrub_text(&err, req.secrets)));
        }
    }

    // 2) URL/SSRF 策略：校验并返回固定解析地址，防止 DNS rebinding。
    let addrs = resolve_url_for_connect_async(req.url, req.policy).await.map_err(|reason| {
        TransportError::Policy(scrub_text(&reason, req.secrets))
    })?;

    // 3) 构造固定解析地址、禁用代理与自动重定向的客户端。
    let client = build_pinned_client(&parsed, &addrs, req.secrets)?;
    let mut builder = client.request(req.method.clone(), parsed.clone());
    for (k, v) in req.headers {
        builder = builder.header(k, v);
    }
    if let Some(body) = req.body {
        builder = builder.json(body);
    }

    let sent = tokio::time::timeout(TRANSPORT_TIMEOUT, builder.send()).await;
    let mut resp = match sent {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            return Err(TransportError::Network(scrub_text(
                &format!(
                    "request failed for {}: {}",
                    redact_url(req.url),
                    err.without_url()
                ),
                req.secrets,
            )));
        }
        Err(_) => {
            return Err(TransportError::Network(format!(
                "request timed out after {}ms for {}",
                TRANSPORT_TIMEOUT.as_millis(),
                redact_url(req.url)
            )));
        }
    };

    let status = resp.status().as_u16();
    if (300..400).contains(&status) {
        return Err(TransportError::Redirect { status });
    }

    let mut body: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                    return Err(TransportError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => {
                return Err(TransportError::Network(scrub_text(
                    &format!(
                        "read body failed for {}: {}",
                        redact_url(req.url),
                        err.without_url()
                    ),
                    req.secrets,
                )));
            }
        }
    }
    let text = String::from_utf8_lossy(&body).into_owned();
    Ok(TransportResponse { status, body: text })
}

/// 授权范围检查。测绘平台与企业信息属于第三方公开数据查询（施工方案 0.2）：只有当请求
/// 使用 `https` 加密连接且 URL 主机名完全匹配 `trusted_hosts`（代码中按平台定义的固定
/// 官方接口主机清单）时，才在 `ScopePolicy` 拒绝的情况下放行；明文 `http` 请求或清单外的
/// 主机都严格按项目授权范围校验，未授权时返回错误。
pub(crate) fn check_scope(
    url: &str,
    scope: &ScopePolicy,
    trusted_hosts: &[&str],
) -> Result<(), String> {
    match scope.check_url(url) {
        Ok(()) => Ok(()),
        Err(err) => {
            if is_trusted_host(url, trusted_hosts) {
                Ok(())
            } else {
                Err(err.to_string())
            }
        }
    }
}

/// 判断请求 URL 是否满足受信主机豁免条件：必须是 `https` 加密连接，并且主机名与清单中的
/// 某一项完全相等（大小写不敏感；不做子域/后缀匹配）。纯函数，供测试与诊断。
pub(crate) fn is_trusted_host(url: &str, trusted_hosts: &[&str]) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    trusted_hosts.iter().any(|allowed| {
        let allowed = allowed.trim().trim_matches(['[', ']']);
        !allowed.is_empty() && allowed.eq_ignore_ascii_case(&host)
    })
}

fn build_pinned_client(
    url: &Url,
    addrs: &[SocketAddr],
    secrets: &[String],
) -> Result<reqwest::Client, TransportError> {
    let mut builder = reqwest::Client::builder()
        .timeout(TRANSPORT_TIMEOUT)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        // 不经过环境变量代理或项目流量代理，连接固定到已校验地址。
        .no_proxy()
        .gzip(true);
    if let Some(host) = url.host_str() {
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        if bare_host.parse::<IpAddr>().is_err() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder.build().map_err(|err| {
        TransportError::Network(scrub_text(
            &format!("failed to build HTTP client: {}", err.without_url()),
            secrets,
        ))
    })
}

/// 把文本中出现的凭证值（原文与 URL 编码形式）以及 URL 查询参数 `apikey` / `key` /
/// `api-key` / `api_key` 的值抹掉。用于所有可能包含服务端回显的错误消息与响应摘要。
pub(crate) fn scrub_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        out = out.replace(secret.as_str(), "***");
        let encoded: String =
            url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        if encoded != *secret {
            out = out.replace(&encoded, "***");
        }
    }
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b(apikey|api-key|api_key|key)=([^&\s"'<>]+)"#)
            .expect("valid credential query regex")
    });
    re.replace_all(&out, "$1=***").into_owned()
}

/// 构造“接口返回非 2xx”的统一错误消息（已脱敏）。
pub(crate) fn http_status_error(
    label: &str,
    url: &str,
    status: u16,
    body: &str,
    secrets: &[String],
) -> String {
    let excerpt: String = body.chars().take(300).collect();
    let excerpt = excerpt.trim();
    let raw = if excerpt.is_empty() {
        format!("{label} 接口返回 HTTP {status}（{}）", redact_url(url))
    } else {
        format!(
            "{label} 接口返回 HTTP {status}（{}）：{excerpt}",
            redact_url(url)
        )
    };
    scrub_text(&raw, secrets)
}

/// 构造“响应无法解析”的统一错误消息（已脱敏，不含响应体原文以防回显凭证）。
pub(crate) fn parse_error(label: &str, url: &str, detail: &str, secrets: &[String]) -> String {
    scrub_text(
        &format!(
            "{label} 响应解析失败（{}）：{detail}",
            redact_url(url)
        ),
        secrets,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_removes_secret_and_query_params() {
        let secret = "PLACEHOLDER_KEY_123".to_string();
        let text = format!(
            "POST https://x.test/a?apikey={} failed for PLACEHOLDER_KEY_123",
            "PLACEHOLDER_VALUE"
        );
        let out = scrub_text(&text, std::slice::from_ref(&secret));
        assert!(!out.contains("PLACEHOLDER_KEY_123"));
        assert!(out.contains("apikey=***"));
        assert!(out.contains("key=***"));
    }

    #[test]
    fn scrub_removes_url_encoded_secret() {
        let secret = "a b+c/=".to_string();
        let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        let text = format!("echo {encoded} and {secret}");
        let out = scrub_text(&text, std::slice::from_ref(&secret));
        assert!(!out.contains(&secret));
        assert!(!out.contains(&encoded));
        assert!(out.contains("***"));
    }

    #[test]
    fn trusted_hosts_are_matched_exactly_against_the_request_host() {
        let narrow = ScopePolicy { domains: vec!["authorized.example".into()], ..Default::default() };
        // Fixed platform hosts are allowed even under a narrow project scope.
        for (url, trusted) in [
            ("https://fofoapi.com/api/v1/search/all?key=PLACEHOLDER", &["fofoapi.com"][..]),
            ("https://107.173.248.139:18999/api/v1/search/all?key=PLACEHOLDER", &["107.173.248.139"][..]),
            ("https://quake.360.net/api/v3/search/quake_service", &["quake.360.net"][..]),
            ("https://hunter.qianxin.com/openApi/search?api-key=PLACEHOLDER", &["hunter.qianxin.com"][..]),
            ("https://api.shodan.io/dns/domain/example.com?key=PLACEHOLDER", &["api.shodan.io"][..]),
            ("https://m.riskbird.com/prod-qbb-api/skills/searchHint?apikey=PLACEHOLDER", &["m.riskbird.com"][..]),
        ] {
            assert!(check_scope(url, &narrow, trusted).is_ok(), "{url}");
        }
        // Plaintext http is never trusted, even when the hostname is in the fixed list.
        for url in [
            "http://fofoapi.com/api?key=PLACEHOLDER",
            "http://107.173.248.139:18999/api/v1/search/all?key=PLACEHOLDER",
        ] {
            let err = check_scope(url, &narrow, &["fofoapi.com", "107.173.248.139"]).unwrap_err();
            assert!(err.contains("out of scope"), "{url}: {err}");
        }
        // Hosts outside the fixed list are NOT exempt from the project scope, including lookalikes.
        for url in [
            "https://evil.example/api?key=PLACEHOLDER",
            "https://fofoapi.com.evil.example/api?key=PLACEHOLDER",
            "https://evil.example/?next=fofoapi.com",
            "https://fofoapi.com@evil.example/api?key=PLACEHOLDER",
            "http://127.0.0.1:8080/api?key=PLACEHOLDER",
        ] {
            let err = check_scope(url, &narrow, &["fofoapi.com"]).unwrap_err();
            assert!(err.contains("out of scope"), "{url}: {err}");
        }
        // If the project scope explicitly allows the host, it passes normally (including http).
        let allows_local = ScopePolicy { cidrs: vec!["127.0.0.0/8".into()], ..Default::default() };
        assert!(check_scope("http://127.0.0.1:8080/api", &allows_local, &[]).is_ok());
        assert!(is_trusted_host("https://FOFOAPI.COM/api?key=x", &["fofoapi.com"]));
        assert!(!is_trusted_host("http://FOFOAPI.COM/api?key=x", &["fofoapi.com"]));
        assert!(!is_trusted_host("https://fofoapi.com.evil.example/api", &["fofoapi.com"]));
    }

    #[tokio::test]
    async fn send_skips_scope_only_for_trusted_hosts_and_rejects_other_unauthorized_hosts() {
        use crate::assets::ce_sources::test_support::{local_policy, start_mock, MockReply};
        let mock = start_mock(|_| MockReply::json(r#"{"ok":true}"#)).await;
        let url = format!("{}/api/v1/search/all?key=PLACEHOLDER_TRANSPORT_KEY", mock.base);
        let narrow = ScopePolicy { domains: vec!["authorized.example".into()], ..Default::default() };
        let policy = local_policy();
        let secrets = vec!["PLACEHOLDER_TRANSPORT_KEY".to_string()];
        let headers: Vec<(String, String)> = Vec::new();

        // Untrusted host outside the project scope: rejected before any request is sent.
        let rejected = send(TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: &policy,
            scope: Some(&narrow),
            trusted_hosts: &["fofoapi.com"],
            secrets: &secrets,
        })
        .await;
        assert!(matches!(rejected, Err(TransportError::Scope(_))), "{rejected:?}");
        assert_eq!(mock.request_count(), 0);

        // Same host listed as a trusted platform host over plaintext HTTP: still rejected
        // because trusted third-party hosts require an encrypted (https) connection.
        let rejected_plaintext = send(TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: &policy,
            scope: Some(&narrow),
            trusted_hosts: &["127.0.0.1"],
            secrets: &secrets,
        })
        .await;
        assert!(matches!(rejected_plaintext, Err(TransportError::Scope(_))), "{rejected_plaintext:?}");
        assert_eq!(mock.request_count(), 0);

        // The same host is allowed when the project scope explicitly includes it.
        let allow_local = ScopePolicy { cidrs: vec!["127.0.0.0/8".into()], ..Default::default() };
        let allowed = send(TransportRequest {
            method: Method::GET,
            url: &url,
            headers: &headers,
            body: None,
            policy: &policy,
            scope: Some(&allow_local),
            trusted_hosts: &[],
            secrets: &secrets,
        })
        .await
        .unwrap();
        assert_eq!(allowed.status, 200);
        assert_eq!(mock.request_count(), 1);
    }
}
