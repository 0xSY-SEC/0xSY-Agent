//! Tavily search provider (API key required).

use super::{
    BROWSER_UA, ProviderCaps, ProviderCred, ProviderError, RawHit, SearchProvider, SearchRequest,
    endpoint_url, field_str, first_non_empty, is_http_url, map_reqwest_err, read_checked_body,
    truncate_chars,
};
use crate::search::query::recency_days;
use serde_json::{Value, json};
use std::time::Duration;

const DEFAULT_URL: &str = "https://api.tavily.com/search";

#[derive(Debug, Default)]
pub struct TavilyProvider;

impl TavilyProvider {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn parse_tavily_value(v: &Value) -> Vec<RawHit> {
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
                published_at: first_non_empty(item, &["published_date", "publishedDate"]),
                sources: vec!["tavily".to_string()],
            })
        })
        .collect()
}

#[async_trait::async_trait]
impl SearchProvider for TavilyProvider {
    fn id(&self) -> &'static str {
        "tavily"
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
            ProviderError::other("tavily requires an API key (set TAVILY_API_KEY or search.providers.tavily.api_key)")
        })?;
        let endpoint = endpoint_url(cred, DEFAULT_URL);
        // Keep the API key in the JSON body (never in the URL query string).
        let mut body = json!({
            "api_key": key,
            "query": if req.query.trim().is_empty() { req.raw_query.as_str() } else { req.query.as_str() },
            "max_results": req.limit,
        });
        if !req.domains.is_empty() {
            body["include_domains"] = json!(req.domains);
        }
        if !req.exclude_domains.is_empty() {
            body["exclude_domains"] = json!(req.exclude_domains);
        }
        if let Some(days) = req.recency.as_deref().and_then(recency_days) {
            body["days"] = json!(days);
        }

        let fut = async {
            let resp = client
                .post(&endpoint)
                .header(reqwest::header::USER_AGENT, BROWSER_UA)
                .json(&body)
                .send()
                .await
                .map_err(map_reqwest_err)?;
            let text = read_checked_body(resp, &[key]).await?;
            let v: Value = serde_json::from_str(&text)
                .map_err(|_| ProviderError::other("tavily: invalid JSON response"))?;
            Ok(parse_tavily_value(&v))
        };
        match tokio::time::timeout(Duration::from_secs(30), fut).await {
            Ok(r) => r,
            Err(_) => Err(ProviderError::timeout("tavily request timed out")),
        }
    }
}
