//! HTTP download helpers with browser-like headers, 5 MiB body cap and charset decoding (§4.3.1).

use crate::browser::policy::{BrowserPolicyConfig, resolve_url_for_connect_async};
use crate::scope::ScopePolicy;
use crate::traffic::{
    AGENT_TRAFFIC_SOURCE, BodyEncoding, NewTrafficExchange, TrafficBody, TrafficState,
    TrafficStore, build_body_from_bytes, infer_resource_type, is_script_resource,
    redact_traffic_url, sanitize_captured_headers, web_fetch_owner,
};
use encoding_rs::{Encoding, GB18030};
use regex::Regex;
use reqwest::header::{ACCEPT, ACCEPT_LANGUAGE, AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, HeaderValue, LOCATION, PROXY_AUTHORIZATION, USER_AGENT};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use url::Url;

pub const CHROME_UA: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub const MAX_PAGE_BYTES: usize = 5 * 1024 * 1024;

/// Attribution + destination for recording `web_fetch` network requests. Constructed from the
/// tool context / [`crate::fetch::FetchEngine`] traffic store; absent for CLI runs.
#[derive(Debug, Clone)]
pub struct FetchTrafficRecorder {
    pub store: Arc<TrafficStore>,
    /// `"{caller_id}:web-fetch"` (aligned with the browser fallback sidecar owner semantics).
    pub owner: String,
    pub session_id: Option<String>,
    pub project_id: Option<String>,
}

impl FetchTrafficRecorder {
    pub fn from_parts(
        store: Arc<TrafficStore>,
        caller_id: Option<&str>,
        session_id: Option<&str>,
        project_id: Option<&str>,
    ) -> Self {
        Self {
            store,
            owner: web_fetch_owner(caller_id),
            session_id: session_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string),
            project_id: project_id.map(str::trim).filter(|p| !p.is_empty()).map(str::to_string),
        }
    }

    /// True when the attached store accepts agent traffic (`enabled` + `max_entries > 0`).
    pub fn is_active(&self) -> bool {
        let cfg = self.store.config();
        cfg.enabled && cfg.max_entries > 0
    }
}

#[allow(clippy::too_many_arguments)]
fn record_fetch_exchange(
    traffic: &FetchTrafficRecorder,
    method: &str,
    request_url: &str,
    response_url: Option<&str>,
    request_headers: BTreeMap<String, String>,
    response_headers: BTreeMap<String, String>,
    status: Option<u16>,
    status_text: Option<String>,
    mime: Option<String>,
    body: Option<&[u8]>,
    full_body_len: u64,
    body_truncated: bool,
    duration_ms: f64,
    ttfb_ms: Option<f64>,
    resource_type_hint: Option<&str>,
    error: Option<String>,
) {
    if !traffic.is_active() {
        return;
    }
    let summary_url = redact_traffic_url(response_url.unwrap_or(request_url));
    let summary_url = summary_url.as_str();
    let mime = mime.map(|m| m.trim().to_ascii_lowercase()).filter(|m| !m.is_empty());
    let resource_type = match resource_type_hint {
        Some(rt) if !rt.is_empty() => rt.to_string(),
        _ => infer_resource_type(mime.as_deref(), summary_url).unwrap_or_else(|| "Other".to_string()),
    };
    let cfg = traffic.store.config();
    let max_body = if is_script_resource(Some(&resource_type), mime.as_deref()) {
        cfg.script_max_body_bytes
    } else {
        cfg.max_body_bytes
    };
    let response_body = body.map(|bytes| {
        build_body_from_bytes(
            response_headers.clone(),
            bytes,
            full_body_len,
            mime.as_deref(),
            max_body,
            body_truncated,
        )
    });
    let request_body = Some(TrafficBody {
        headers: request_headers,
        body: None,
        body_encoding: BodyEncoding::Text,
        body_truncated: false,
        body_unavailable: false,
        body_partial: false,
    });
    let state = if error.is_some() { TrafficState::Failed } else { TrafficState::Complete };
    let exchange = NewTrafficExchange {
        source: AGENT_TRAFFIC_SOURCE.to_string(),
        owner: Some(traffic.owner.clone()),
        session_id: traffic.session_id.clone(),
        project_id: traffic.project_id.clone(),
        method: method.to_string(),
        url: summary_url.to_string(),
        status,
        status_text,
        mime,
        resource_type: Some(resource_type),
        state,
        duration_ms: Some(duration_ms),
        ttfb_ms,
        request: request_body,
        response: response_body,
        response_body_bytes: if body.is_some() { Some(full_body_len) } else { None },
        wire_bytes: if body.is_some() { Some(full_body_len) } else { None },
        error,
        ..NewTrafficExchange::default()
    };
    let store = Arc::clone(&traffic.store);
    let _ = store.record_exchange(exchange);
}

fn reqwest_headers_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    sanitize_captured_headers(
        headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())),
    )
}

pub fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(CHROME_UA)
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(10))
        // Redirects are followed manually in `download_inner` so every hop is re-validated by the
        // repository URL/SSRF policy before any request is sent to it.
        .redirect(reqwest::redirect::Policy::none())
        // Never route validated requests through environment proxies (HTTP_PROXY et al.): the
        // pinned IP would not be the actual egress target otherwise.
        .no_proxy()
        .gzip(true)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Build a client whose DNS for `url`'s host is pinned to the pre-validated `addrs` returned
/// by `resolve_url_for_connect_async`. This closes the DNS-rebinding TOCTOU window between
/// the policy check and the actual TCP connection, and disables environment proxies so the
/// connection always goes to the validated address.
fn build_pinned_client(url: &Url, addrs: &[SocketAddr]) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(CHROME_UA)
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .gzip(true);
    if let Some(host) = url.host_str() {
        let bare_host = host.trim_start_matches('[').trim_end_matches(']');
        if bare_host.parse::<IpAddr>().is_err() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(host, addrs);
        }
    }
    builder
        .build()
        .map_err(|err| format!("failed to build pinned HTTP client: {}", err.without_url()))
}

#[derive(Debug, Clone)]
pub struct DownloadedPage {
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub mime_type: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub body: Vec<u8>,
    pub text: String,
    pub truncated: bool,
}

impl DownloadedPage {
    pub fn is_html(&self) -> bool {
        if self.mime_type == "text/html" || self.mime_type == "application/xhtml+xml" {
            return true;
        }
        if self.mime_type.is_empty() {
            let head = &self.body[..self.body.len().min(512)];
            let s = String::from_utf8_lossy(head).to_ascii_lowercase();
            return s.contains("<html") || s.contains("<!doctype html") || s.contains("<body");
        }
        false
    }

    pub fn is_textual(&self) -> bool {
        if self.is_html() {
            return true;
        }
        let m = self.mime_type.as_str();
        m.starts_with("text/")
            || m == "application/json"
            || m == "application/xml"
            || m == "application/javascript"
            || m == "application/x-javascript"
            || m == "application/rss+xml"
            || m == "application/atom+xml"
            || m == "application/yaml"
            || m == "application/x-yaml"
            || m == "application/markdown"
            || m.ends_with("+json")
            || m.ends_with("+xml")
    }
}

/// Strip query and fragment (and any userinfo) so sensitive tokens never appear in errors/logs.
pub fn redact_url(raw: &str) -> String {
    if let Ok(u) = url::Url::parse(raw) {
        let host = u.host_str().unwrap_or("");
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        return format!("{}://{host}{port}{}", u.scheme(), u.path());
    }
    raw.split(['?', '#']).next().unwrap_or(raw).to_string()
}

fn charset_from_content_type(ct: &str) -> Option<String> {
    for part in ct.split(';').skip(1) {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let label = v.trim().trim_matches(['"', '\'']).trim().to_string();
            if !label.is_empty() {
                return Some(label);
            }
        }
    }
    None
}

fn meta_charset_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<meta\b[^>]*?\bcharset\s*=\s*["']?\s*([a-zA-Z0-9_:-]+)"#).unwrap()
    })
}

fn charset_from_meta(bytes: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_string();
    meta_charset_regex()
        .captures(&head)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn decode_utf8_then_gbk(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    let (cow, _, had_errors) = GB18030.decode(bytes);
    if !had_errors {
        return cow.into_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decode body bytes: strip UTF-8 BOM, honor Content-Type charset then HTML meta charset,
/// special-case GBK/GB2312/GB18030 -> GB18030, and fall back for invalid UTF-8 without charset.
pub fn decode_text(bytes: &[u8], content_type: &str) -> String {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let label = charset_from_content_type(content_type).or_else(|| charset_from_meta(body));
    match label {
        Some(l) => {
            let clean = l.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
            if clean.is_empty() || clean == "utf-8" || clean == "utf8" {
                return decode_utf8_then_gbk(body);
            }
            if clean.contains("gbk") || clean.contains("gb2312") || clean.contains("gb18030") {
                return GB18030.decode(body).0.into_owned();
            }
            if let Some(enc) = Encoding::for_label(clean.as_bytes()) {
                return enc.decode(body).0.into_owned();
            }
            decode_utf8_then_gbk(body)
        }
        None => decode_utf8_then_gbk(body),
    }
}

fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// Maximum redirect hops followed manually (each hop is policy-checked before sending).
const MAX_FETCH_REDIRECTS: usize = 10;

pub async fn download(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
) -> Result<DownloadedPage, String> {
    download_with_policy(client, url, extra_headers, &BrowserPolicyConfig::default()).await
}

/// [`download`] with an explicit URL/SSRF policy (initial URL + every redirect hop validated).
pub async fn download_with_policy(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
    policy: &BrowserPolicyConfig,
) -> Result<DownloadedPage, String> {
    download_inner(client, url, extra_headers, None, None, policy, None).await
}

/// [`download_with_policy`] with an additional project scope hard gate applied to the initial
/// URL and every redirect target.
pub async fn download_with_policy_and_scope(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
    policy: &BrowserPolicyConfig,
    scope: Option<&ScopePolicy>,
) -> Result<DownloadedPage, String> {
    download_inner(client, url, extra_headers, None, None, policy, scope).await
}

/// [`download`] that also records the real network exchange into `traffic` (when present)
/// with the given resource-type hint (inferred from MIME/URL when `None`). Non-2xx responses
/// and transport failures are recorded as well, before the original error is returned.
pub async fn download_recorded(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
    traffic: Option<&FetchTrafficRecorder>,
    resource_type_hint: Option<&str>,
) -> Result<DownloadedPage, String> {
    download_recorded_with_policy(
        client,
        url,
        extra_headers,
        traffic,
        resource_type_hint,
        &BrowserPolicyConfig::default(),
    )
    .await
}

/// [`download_recorded`] with an explicit URL/SSRF policy (initial URL + every redirect hop
/// validated; DNS failures/timeouts fail closed).
pub async fn download_recorded_with_policy(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
    traffic: Option<&FetchTrafficRecorder>,
    resource_type_hint: Option<&str>,
    policy: &BrowserPolicyConfig,
) -> Result<DownloadedPage, String> {
    download_inner(client, url, extra_headers, traffic, resource_type_hint, policy, None).await
}

/// [`download_recorded_with_policy`] with an additional project scope hard gate applied to the
/// initial URL and every redirect target (out-of-scope redirects are not followed).
pub async fn download_recorded_with_policy_and_scope(
    client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
    traffic: Option<&FetchTrafficRecorder>,
    resource_type_hint: Option<&str>,
    policy: &BrowserPolicyConfig,
    scope: Option<&ScopePolicy>,
) -> Result<DownloadedPage, String> {
    download_inner(client, url, extra_headers, traffic, resource_type_hint, policy, scope).await
}

#[allow(clippy::too_many_arguments)]
async fn download_inner(
    _client: &reqwest::Client,
    url: &str,
    extra_headers: &[(String, String)],
    traffic: Option<&FetchTrafficRecorder>,
    resource_type_hint: Option<&str>,
    policy: &BrowserPolicyConfig,
    scope: Option<&ScopePolicy>,
) -> Result<DownloadedPage, String> {
    let started = Instant::now();
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,text/markdown;q=0.8,text/plain;q=0.7,*/*;q=0.5",
        ),
    );
    headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7"));
    headers.insert(USER_AGENT, HeaderValue::from_static(CHROME_UA));
    for (k, v) in extra_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
    let mut request_headers = reqwest_headers_map(&headers);
    let mut current_url = Url::parse(url)
        .map_err(|e| format!("invalid URL `{}`: {e}", redact_url(url)))?;
    if current_url.scheme() != "http" && current_url.scheme() != "https" {
        return Err(format!(
            "blocked by policy: scheme `{}` is not allowed (only http and https are permitted)",
            current_url.scheme()
        ));
    }
    let mut redirects = 0usize;
    let mut resp;
    let final_url;
    loop {
        // Project scope hard gate checks every hop (initial URL and every redirect target)
        // before any DNS resolution or connection; out-of-scope redirects are never followed.
        if let Some(scope) = scope {
            if let Err(err) = scope.check_url(current_url.as_str()) {
                let message = if redirects == 0 {
                    format!("blocked by project scope: {err}")
                } else {
                    format!("redirect target out of project scope: {err}")
                };
                if let Some(rec) = traffic {
                    record_fetch_exchange(
                        rec,
                        "GET",
                        url,
                        None,
                        request_headers.clone(),
                        BTreeMap::new(),
                        None,
                        None,
                        None,
                        None,
                        0,
                        false,
                        started.elapsed().as_secs_f64() * 1000.0,
                        None,
                        resource_type_hint,
                        Some(message.clone()),
                    );
                }
                return Err(message);
            }
        }
        // Validate this hop (initial URL and every redirect target) before sending. DNS
        // resolution errors/timeouts fail closed, and the returned validated addresses are
        // pinned into a per-hop client (+ `.no_proxy()`) so the actual TCP connection goes
        // to the checked IP instead of re-resolving the hostname or using a proxy.
        let addrs = match resolve_url_for_connect_async(current_url.as_str(), policy).await {
            Ok(addrs) => addrs,
            Err(reason) => {
                let message = if redirects == 0 {
                    format!("blocked by policy: {reason}")
                } else {
                    format!("blocked by policy on redirect: {reason}")
                };
                if let Some(rec) = traffic {
                    record_fetch_exchange(
                        rec,
                        "GET",
                        url,
                        None,
                        request_headers.clone(),
                        BTreeMap::new(),
                        None,
                        None,
                        None,
                        None,
                        0,
                        false,
                        started.elapsed().as_secs_f64() * 1000.0,
                        None,
                        resource_type_hint,
                        Some(message.clone()),
                    );
                }
                return Err(message);
            }
        };
        let hop_client = match build_pinned_client(&current_url, &addrs) {
            Ok(client) => client,
            Err(message) => {
                if let Some(rec) = traffic {
                    record_fetch_exchange(
                        rec,
                        "GET",
                        url,
                        None,
                        request_headers.clone(),
                        BTreeMap::new(),
                        None,
                        None,
                        None,
                        None,
                        0,
                        false,
                        started.elapsed().as_secs_f64() * 1000.0,
                        None,
                        resource_type_hint,
                        Some(message.clone()),
                    );
                }
                return Err(message);
            }
        };
        request_headers = reqwest_headers_map(&headers);
        let sent = hop_client
            .get(current_url.clone())
            .headers(headers.clone())
            .send()
            .await;
        let resp_now = match sent {
            Ok(r) => r,
            Err(e) => {
                let message = format!(
                    "request failed for {}: {}",
                    redact_url(current_url.as_str()),
                    e.without_url()
                );
                if let Some(rec) = traffic {
                    record_fetch_exchange(
                        rec,
                        "GET",
                        url,
                        None,
                        request_headers.clone(),
                        BTreeMap::new(),
                        None,
                        None,
                        None,
                        None,
                        0,
                        false,
                        started.elapsed().as_secs_f64() * 1000.0,
                        None,
                        resource_type_hint,
                        Some(message.clone()),
                    );
                }
                return Err(message);
            }
        };
        let hop_status = resp_now.status().as_u16();
        if matches!(hop_status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = resp_now
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                if redirects >= MAX_FETCH_REDIRECTS {
                    return Err(format!(
                        "too many redirects (max {MAX_FETCH_REDIRECTS}) for {}",
                        redact_url(url)
                    ));
                }
                let next = current_url.join(&location).map_err(|e| {
                    format!("invalid redirect location `{location}`: {e}")
                })?;
                if next.scheme() != "http" && next.scheme() != "https" {
                    return Err(format!(
                        "blocked by policy on redirect: scheme `{}` is not allowed",
                        next.scheme()
                    ));
                }
                let same_origin = next.scheme() == current_url.scheme()
                    && next.host_str() == current_url.host_str()
                    && next.port_or_known_default() == current_url.port_or_known_default();
                if !same_origin {
                    // Never forward credentials cross-origin.
                    headers.remove(AUTHORIZATION);
                    headers.remove(COOKIE);
                    headers.remove(PROXY_AUTHORIZATION);
                }
                current_url = next;
                redirects += 1;
                continue;
            }
        }
        resp = resp_now;
        final_url = current_url.to_string();
        break;
    }
    let ttfb_ms = started.elapsed().as_secs_f64() * 1000.0;

    let status = resp.status();
    let status_u16 = status.as_u16();
    let status_text = status.canonical_reason().map(str::to_string);
    let content_type = header_string(resp.headers(), CONTENT_TYPE.as_str()).unwrap_or_default();
    let mime_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mime_opt = (!mime_type.is_empty()).then(|| mime_type.clone());
    let etag = header_string(resp.headers(), "etag");
    let last_modified = header_string(resp.headers(), "last-modified");
    let response_headers = reqwest_headers_map(resp.headers());

    if status_u16 == 304 {
        if let Some(rec) = traffic {
            record_fetch_exchange(
                rec,
                "GET",
                url,
                Some(&final_url),
                request_headers,
                response_headers,
                Some(status_u16),
                status_text,
                mime_opt,
                None,
                0,
                false,
                started.elapsed().as_secs_f64() * 1000.0,
                Some(ttfb_ms),
                resource_type_hint,
                None,
            );
        }
        return Ok(DownloadedPage {
            final_url,
            status: 304,
            content_type,
            mime_type,
            etag,
            last_modified,
            body: Vec::new(),
            text: String::new(),
            truncated: false,
        });
    }

    let mut body: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut read_error: Option<String> = None;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > MAX_PAGE_BYTES {
                    let remain = MAX_PAGE_BYTES.saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..remain]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                read_error = Some(format!(
                    "read body failed for {}: {}",
                    redact_url(&final_url),
                    e.without_url()
                ));
                break;
            }
        }
    }

    if !status.is_success() {
        if let Some(rec) = traffic {
            record_fetch_exchange(
                rec,
                "GET",
                url,
                Some(&final_url),
                request_headers,
                response_headers,
                Some(status_u16),
                status_text,
                mime_opt,
                Some(&body),
                body.len() as u64,
                truncated,
                started.elapsed().as_secs_f64() * 1000.0,
                Some(ttfb_ms),
                resource_type_hint,
                None,
            );
        }
        return Err(format!("HTTP {} for {}", status_u16, redact_url(&final_url)));
    }

    if let Some(err) = &read_error {
        if let Some(rec) = traffic {
            record_fetch_exchange(
                rec,
                "GET",
                url,
                Some(&final_url),
                request_headers,
                response_headers,
                Some(status_u16),
                status_text,
                mime_opt,
                Some(&body),
                body.len() as u64,
                truncated,
                started.elapsed().as_secs_f64() * 1000.0,
                Some(ttfb_ms),
                resource_type_hint,
                Some(err.clone()),
            );
        }
        return Err(err.clone());
    }

    if let Some(rec) = traffic {
        record_fetch_exchange(
            rec,
            "GET",
            url,
            Some(&final_url),
            request_headers,
            response_headers,
            Some(status_u16),
            status_text,
            mime_opt,
            Some(&body),
            body.len() as u64,
            truncated,
            started.elapsed().as_secs_f64() * 1000.0,
            Some(ttfb_ms),
            resource_type_hint,
            None,
        );
    }

    let text = decode_text(&body, &content_type);
    Ok(DownloadedPage {
        final_url,
        status: status_u16,
        content_type,
        mime_type,
        etag,
        last_modified,
        body,
        text,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_gbk_bytes_without_charset_and_with_header() {
        let sample = "中文测试正文：网络安全与渗透测试基础知识讲解，重复字符保证样本充足。";
        let (gbk_bytes, _, _) = encoding_rs::GBK.encode(sample);
        // No charset in Content-Type and invalid UTF-8 -> must fall back to GB18030.
        let decoded = decode_text(&gbk_bytes, "text/html");
        assert_eq!(decoded, sample);

        // Explicit Content-Type charset=gbk.
        let decoded_hdr = decode_text(&gbk_bytes, "text/html; charset=gbk");
        assert_eq!(decoded_hdr, sample);

        // Meta charset inside HTML head.
        let mut with_meta = b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gb2312\"></head><body>".to_vec();
        with_meta.extend_from_slice(&gbk_bytes);
        with_meta.extend_from_slice(b"</body></html>");
        let decoded_meta = decode_text(&with_meta, "text/html");
        assert!(decoded_meta.contains(sample), "meta charset decode failed: {decoded_meta}");
    }

    #[test]
    fn decode_strips_utf8_bom_and_handles_latin1() {
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice("你好 world".as_bytes());
        assert_eq!(decode_text(&with_bom, "text/plain"), "你好 world");
        let latin1_hello = [0x68u8, 0xE9, 0x6c, 0x6c, 0x6f];
        assert_eq!(decode_text(&latin1_hello, "text/plain; charset=iso-8859-1"), "héllo");
        let latin1 = [0x63u8, 0x61, 0x66, 0xE9]; // "café" in ISO-8859-1
        assert_eq!(decode_text(&latin1, "text/plain; charset=windows-1252"), "café");
    }

    #[test]
    fn record_fetch_exchange_redacts_userinfo_and_query_tokens() {
        let store = Arc::new(TrafficStore::new(crate::traffic::TrafficConfig::default()));
        let rec = FetchTrafficRecorder::from_parts(store.clone(), Some("main"), Some("s1"), Some("p1"));
        record_fetch_exchange(
            &rec,
            "GET",
            "https://user:pa55word@h.test/api?token=FETCH_SECRET_1&page=1",
            Some("https://user:pa55word@h.test/final?api_key=FETCH_SECRET_2&page=2"),
            BTreeMap::new(),
            BTreeMap::new(),
            Some(200),
            Some("OK".into()),
            Some("text/plain".into()),
            Some(b"ok"),
            2,
            false,
            1.0,
            None,
            None,
            None,
        );
        let d = store.get(1).expect("traffic entry recorded");
        assert_eq!(d.summary.url, "https://h.test/final?api_key=***&page=2");
        assert_eq!(d.summary.host, "h.test");
        let raw = serde_json::to_string(&d).unwrap();
        assert!(!raw.contains("FETCH_SECRET_1"), "{raw}");
        assert!(!raw.contains("FETCH_SECRET_2"), "{raw}");
        assert!(!raw.contains("pa55word"), "{raw}");
    }

    #[tokio::test]
    async fn download_reads_body_and_redacts_query_on_http_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path.starts_with("/fail") {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforbidden";
                        stream.write_all(resp.as_bytes()).await.unwrap();
                    } else if path.starts_with("/nm") {
                        let resp = "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n";
                        stream.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        let body = "hello world".as_bytes();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(head.as_bytes()).await.unwrap();
                        stream.write_all(body).await.unwrap();
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = build_http_client();
        let base = format!("http://{addr}");
        // Local mock servers are loopback; opt out of block_private for this transport test.
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let ok = download_with_policy(&client, &format!("{base}/ok"), &[("If-None-Match".into(), "\"old\"".into())], &policy)
            .await
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.text, "hello world");
        assert_eq!(ok.etag.as_deref(), Some("\"v1\""));
        assert!(ok.is_textual());
        assert!(!ok.truncated);

        let nm = download_with_policy(&client, &format!("{base}/nm"), &[], &policy).await.unwrap();
        assert_eq!(nm.status, 304);
        assert!(nm.body.is_empty());

        let err = download_with_policy(&client, &format!("{base}/fail?token=supersecret123"), &[], &policy)
            .await
            .unwrap_err();
        assert!(err.contains("HTTP 403"), "{err}");
        assert!(err.contains("/fail"), "{err}");
        assert!(!err.contains("supersecret123"), "query token leaked: {err}");
        server.abort();
    }

    #[tokio::test]
    async fn scope_rejects_out_of_scope_initial_url_and_redirect_without_following() {
        use crate::scope::ScopePolicy;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_server = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_server);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let resp = if path.starts_with("/start") {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/out\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            addr.port()
                        )
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = build_http_client();
        let policy = BrowserPolicyConfig { block_private: false, ..Default::default() };
        let scope = ScopePolicy { domains: vec!["127.0.0.1".into()], ..ScopePolicy::default() };

        // Out-of-scope initial URL → rejected before any request is sent.
        let err = download_with_policy_and_scope(
            &client,
            "http://localhost/",
            &[],
            &policy,
            Some(&scope),
        )
        .await
        .unwrap_err();
        assert!(err.contains("blocked by project scope"), "{err}");
        assert!(err.contains("out of scope"), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no request for out-of-scope initial URL");

        // In-scope initial URL redirecting to an out-of-scope host is not followed.
        let err = download_with_policy_and_scope(
            &client,
            &format!("http://{addr}/start"),
            &[],
            &policy,
            Some(&scope),
        )
        .await
        .unwrap_err();
        assert!(err.contains("redirect target out of project scope"), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "only the in-scope first hop was requested");

        // The same redirect is followed when no scope is configured.
        let ok = download_with_policy(&client, &format!("http://{addr}/start"), &[], &policy)
            .await
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.text, "ok");
        server.abort();
    }
}
