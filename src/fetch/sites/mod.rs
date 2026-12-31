//! Dedicated site parsers (GitHub, X/Twitter, arXiv, WeChat) and shared site context (§4.3.5).

pub mod arxiv;
pub mod github;
pub mod wechat;
pub mod x;

use crate::fetch::cache::PageCache;
use reqwest::Client;
use url::Url;

#[derive(Debug, Clone)]
pub struct SiteContext {
    pub client: Client,
    pub github_api_base: String,
    pub fxtwitter_base: String,
    pub jina_base: String,
    pub arxiv_html_base: String,
    pub arxiv_api_base: String,
    /// Optional cache used by GitHub API ETag revalidation (`gh:<url>` keys).
    pub cache: Option<PageCache>,
    /// Project/session isolation scope for dedicated-parser cache keys (set by `FetchEngine`).
    pub cache_scope: Option<String>,
    /// Test-only switch that allows jina remote reader requests against 127.0.0.1 mock servers.
    pub allow_remote_for_local_test: bool,
    /// Optional `web_fetch` traffic recorder set by `FetchEngine` for site-parser HTTP calls.
    pub traffic: Option<crate::fetch::http::FetchTrafficRecorder>,
    /// URL/SSRF policy enforced for site-parser HTTP calls (set by `FetchEngine`).
    pub policy: Option<crate::browser::policy::BrowserPolicyConfig>,
    /// Project/session scope hard gate enforced for site-parser HTTP calls, including secondary
    /// API requests and every redirect hop (set by `FetchEngine`).
    pub scope: Option<std::sync::Arc<crate::scope::ScopePolicy>>,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

impl SiteContext {
    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn from_env() -> Self {
        Self {
            client: crate::fetch::http::build_http_client(),
            github_api_base: env_or("OXSY_GITHUB_API_BASE", "https://api.github.com"),
            fxtwitter_base: env_or("OXSY_FXTWITTER_API_BASE", "https://api.fxtwitter.com"),
            jina_base: env_or("OXSY_JINA_BASE_URL", "https://r.jina.ai"),
            arxiv_html_base: env_or("OXSY_ARXIV_BASE", "https://arxiv.org"),
            arxiv_api_base: env_or("OXSY_ARXIV_API_BASE", "https://export.arxiv.org"),
            cache: None,
            cache_scope: None,
            allow_remote_for_local_test: false,
            traffic: None,
            policy: None,
            scope: None,
        }
    }

    /// Download through the shared `http::download_recorded` path so site-parser requests are
    /// captured as `source: "agent"` traffic when a recorder is attached. The URL/SSRF policy
    /// from `FetchEngine` and the project/session scope (when set) are applied to the request
    /// and every redirect hop.
    pub async fn download(
        &self,
        url: &str,
        headers: &[(String, String)],
        resource_type: Option<&str>,
    ) -> Result<crate::fetch::http::DownloadedPage, String> {
        let default_policy;
        let policy = match &self.policy {
            Some(p) => p,
            None => {
                default_policy = crate::browser::policy::BrowserPolicyConfig::default();
                &default_policy
            }
        };
        crate::fetch::http::download_recorded_with_policy_and_scope(
            &self.client,
            url,
            headers,
            self.traffic.as_ref(),
            resource_type,
            policy,
            self.scope.as_deref(),
        )
        .await
    }
}

impl Default for SiteContext {
    fn default() -> Self {
        Self::from_env()
    }
}

#[derive(Debug, Clone, Default)]
pub struct SiteResult {
    pub title: String,
    pub author: String,
    pub published_at: String,
    pub final_url: String,
    pub content: String,
    pub source: String,
    pub etag: Option<String>,
    pub image_urls: Vec<String>,
    pub from_cache: bool,
}

pub async fn try_site_parser(ctx: &SiteContext, url: &Url) -> Option<Result<SiteResult, String>> {
    let raw_host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let host = raw_host.strip_prefix("www.").unwrap_or(&raw_host);

    if host == "github.com" {
        return github::try_fetch(ctx, url).await;
    }
    if raw_host == "mp.weixin.qq.com" {
        return Some(wechat::fetch(ctx, url).await);
    }
    if x::matches(url) {
        return Some(x::fetch(ctx, url).await);
    }
    if arxiv::matches(url) {
        return Some(arxiv::fetch(ctx, url).await);
    }
    None
}

/// Non-empty path segments of `url` (leading/trailing slashes produce no empty entries).
pub fn non_empty_segments(url: &Url) -> Vec<&str> {
    url.path_segments()
        .map(|s| s.filter(|part| !part.is_empty()).collect())
        .unwrap_or_default()
}

fn percent_encode_impl(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/');
        if ok {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn encode_path_keep_slash(s: &str) -> String {
    percent_encode_impl(s, true)
}

pub fn encode_component(s: &str) -> String {
    percent_encode_impl(s, false)
}
