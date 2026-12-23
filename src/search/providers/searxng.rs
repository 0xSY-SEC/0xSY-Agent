//! SearXNG self-hosted search provider (`base_url` required).

use super::{
    build_domain_query,     BROWSER_UA, ProviderCaps, ProviderCred, ProviderError, RawHit, SearchProvider, SearchRequest,
    field_str, first_non_empty, is_http_url, map_reqwest_err, read_checked_body, truncate_chars, url_with_query,
};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Default)]
pub struct SearxngProvider;

impl SearxngProvider {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn searxng_endpoint(base_url: &str) -> String {
    let b = base_url.trim().trim_end_matches('/');
    if b.ends_with("/search") { b.to_string() } else { format!("{b}/search") }
}

pub(crate) fn parse_searxng_value(v: &Value) -> Vec<RawHit> {
    let Some(items) = v.get("results").and_then(|r| r.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let url = field_str(item, "url");
            if !is_http_url(&url) {
                return None;
            }
            Some(RawHit {
                title: field_str(item, "title"),
                url,
                snippet: truncate_chars(&field_str(item, "content"), 800),
                published_at: first_non_empty(item, &["publishedDate", "published_date"]),
                sources: vec!["searxng".to_string()],
            })
        })
        .collect()
}

#[async_trait::async_trait]
impl SearchProvider for SearxngProvider {
    fn id(&self) -> &'static str {
        "searxng"
    }

    fn supports_free(&self) -> bool {
        false
    }

    fn caps(&self, _keyed: bool) -> ProviderCaps {
        ProviderCaps { server_side_domains: true, server_side_recency: false }
    }

    async fn search(
        &self,
        req: &SearchRequest,
        cred: &ProviderCred,
        client: &reqwest::Client,
    ) -> Result<Vec<RawHit>, ProviderError> {
        let base = cred.non_blank_base_url().ok_or_else(|| {
            ProviderError::other(
                "searxng requires base_url (set SEARXNG_URL or search.providers.searxng.base_url)",
            )
        })?;
        let endpoint = searxng_endpoint(base);
        let token = cred.non_blank_key().unwrap_or("");
        let params = [
            ("q".to_string(), build_domain_query(req)),
            ("format".to_string(), "json".to_string()),
        ];

        let url = url_with_query(&endpoint, &params)?;
        let fut = async {
            let mut rb = client
                .get(url)
                .header(reqwest::header::USER_AGENT, BROWSER_UA)
                .header(reqwest::header::ACCEPT, "application/json");
            if !token.is_empty() {
                rb = rb.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let resp = rb.send().await.map_err(map_reqwest_err)?;
            let text = read_checked_body(resp, &[token]).await?;
            let v: Value = serde_json::from_str(&text)
                .map_err(|_| ProviderError::other("searxng: invalid JSON response"))?;
            Ok(parse_searxng_value(&v))
        };
        match tokio::time::timeout(Duration::from_secs(30), fut).await {
            Ok(r) => r,
            Err(_) => Err(ProviderError::timeout("searxng request timed out")),
        }
    }
}
