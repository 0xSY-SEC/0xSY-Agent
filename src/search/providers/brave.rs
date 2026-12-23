//! Brave Web Search provider (API key required).

use super::{
    build_domain_query,     BROWSER_UA, ProviderCaps, ProviderCred, ProviderError, RawHit, SearchProvider, SearchRequest,
    endpoint_url, field_str, is_http_url, map_reqwest_err, read_checked_body, truncate_chars, url_with_query,
};
use crate::search::query::normalize_recency;
use serde_json::Value;
use std::time::Duration;

const DEFAULT_URL: &str = "https://api.search.brave.com/res/v1/web/search";

#[derive(Debug, Default)]
pub struct BraveProvider;

impl BraveProvider {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn parse_brave_value(v: &Value) -> Vec<RawHit> {
    let Some(items) = v.get("web").and_then(|w| w.get("results")).and_then(|r| r.as_array()) else {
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
                snippet: truncate_chars(&field_str(item, "description"), 800),
                published_at: {
                    let page_age = field_str(item, "page_age");
                    if page_age.is_empty() { field_str(item, "age") } else { page_age }
                },
                sources: vec!["brave".to_string()],
            })
        })
        .collect()
}

#[async_trait::async_trait]
impl SearchProvider for BraveProvider {
    fn id(&self) -> &'static str {
        "brave"
    }

    fn supports_free(&self) -> bool {
        false
    }

    fn caps(&self, _keyed: bool) -> ProviderCaps {
        ProviderCaps { server_side_domains: true, server_side_recency: true }
    }

    async fn search(
        &self,
        req: &SearchRequest,
        cred: &ProviderCred,
        client: &reqwest::Client,
    ) -> Result<Vec<RawHit>, ProviderError> {
        let key = cred.non_blank_key().ok_or_else(|| {
            ProviderError::other("brave requires an API key (set BRAVE_API_KEY or BRAVE_SEARCH_API_KEY)")
        })?;
        let endpoint = endpoint_url(cred, DEFAULT_URL);
        let mut params: Vec<(String, String)> = vec![
            ("q".to_string(), build_domain_query(req)),
            ("count".to_string(), req.limit.clamp(1, 20).to_string()),
        ];
        if let Some(r) = req.recency.as_deref().and_then(normalize_recency) {
            let f = match r {
                "day" => "pd",
                "week" => "pw",
                "month" => "pm",
                "year" => "py",
                _ => "",
            };
            if !f.is_empty() {
                params.push(("freshness".to_string(), f.to_string()));
            }
        }

        let url = url_with_query(&endpoint, &params)?;
        let fut = async {
            let resp = client
                .get(url)
                .header(reqwest::header::USER_AGENT, BROWSER_UA)
                .header("X-Subscription-Token", key)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(map_reqwest_err)?;
            let text = read_checked_body(resp, &[key]).await?;
            let v: Value = serde_json::from_str(&text)
                .map_err(|_| ProviderError::other("brave: invalid JSON response"))?;
            Ok(parse_brave_value(&v))
        };
        match tokio::time::timeout(Duration::from_secs(30), fut).await {
            Ok(r) => r,
            Err(_) => Err(ProviderError::timeout("brave request timed out")),
        }
    }
}
