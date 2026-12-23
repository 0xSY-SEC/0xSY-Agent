//! AnySearch provider (free REST, optional Bearer token).

use super::{
    build_domain_query,     BROWSER_UA, ProviderCaps, ProviderCred, ProviderError, RawHit, SearchProvider, SearchRequest,
    endpoint_url, field_str, first_non_empty, http_error, is_http_url, map_reqwest_err, truncate_chars,
};
use crate::search::query::{unwrap_redirect_url};
use serde_json::{Value, json};
use std::time::Duration;

const DEFAULT_URL: &str = "https://api.anysearch.com/v1/search";

#[derive(Debug, Default)]
pub struct AnySearchProvider;

impl AnySearchProvider {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn parse_anysearch_value(v: &Value) -> Result<Vec<RawHit>, ProviderError> {
    if let Some(code) = v.get("code") {
        let code_num = code.as_i64().or_else(|| code.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
        if code_num.is_some_and(|c| c != 0) {
            let msg = first_non_empty(v, &["message", "msg"]);
            return Err(ProviderError::other(if msg.is_empty() {
                format!("anysearch returned non-zero code {code_num:?}")
            } else {
                format!("anysearch code {}: {msg}", code_num.unwrap_or(-1))
            }));
        }
    }

    let items = v
        .get("data")
        .and_then(|d| d.get("results"))
        .and_then(|r| r.as_array())
        .or_else(|| v.get("results").and_then(|r| r.as_array()));

    let Some(items) = items else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for item in items {
        let raw_url = field_str(item, "url");
        let url = unwrap_redirect_url(&raw_url);
        if !is_http_url(&url) {
            continue;
        }
        out.push(RawHit {
            title: field_str(item, "title"),
            url,
            snippet: truncate_chars(&first_non_empty(item, &["snippet", "content"]), 800),
            published_at: first_non_empty(item, &["published_at", "publishedDate", "publish_date"]),
            sources: vec!["anysearch".to_string()],
        });
    }
    Ok(out)
}

#[async_trait::async_trait]
impl SearchProvider for AnySearchProvider {
    fn id(&self) -> &'static str {
        "anysearch"
    }

    fn supports_free(&self) -> bool {
        true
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
        let endpoint = endpoint_url(cred, DEFAULT_URL);
        let key = cred.non_blank_key().unwrap_or("");
        let body = json!({"query": build_domain_query(req), "limit": req.limit});

        let fut = async {
            let mut rb = client
                .post(&endpoint)
                .header(reqwest::header::USER_AGENT, BROWSER_UA)
                .json(&body);
            if !key.is_empty() {
                rb = rb.header(reqwest::header::AUTHORIZATION, format!("Bearer {key}"));
            }
            let resp = rb.send().await.map_err(map_reqwest_err)?;
            let status = resp.status();
            let retry = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = resp.text().await.map_err(map_reqwest_err)?;
            if !status.is_success() {
                return Err(http_error(status.as_u16(), retry.as_deref(), &text, &[key]));
            }
            let v: Value = serde_json::from_str(&text)
                .map_err(|_| ProviderError::other("anysearch: invalid JSON response"))?;
            parse_anysearch_value(&v)
        };

        match tokio::time::timeout(Duration::from_secs(30), fut).await {
            Ok(r) => r,
            Err(_) => Err(ProviderError::timeout("anysearch request timed out")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwraps_wrapped_urls_and_picks_snippet_or_content() {
        let v = json!({
            "code": 0,
            "data": {"results": [
                {"title": "X post", "url": "https://www.google.com/goto?url=https%3A%2F%2Fx.com%2Fu%2Fstatus%2F1", "snippet": "", "content": "full content here"},
                {"title": "DDG", "url": "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpost", "snippet": "snip"}
            ]}
        });
        let hits = parse_anysearch_value(&v).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].url, "https://x.com/u/status/1");
        assert_eq!(hits[0].snippet, "full content here");
        assert_eq!(hits[1].url, "https://example.com/post");
        assert_eq!(hits[1].snippet, "snip");
        assert_eq!(hits[0].sources, vec!["anysearch".to_string()]);
    }

    #[test]
    fn non_zero_code_errors() {
        let v = json!({"code": 1001, "message": "quota exceeded", "data": {"results": []}});
        let err = parse_anysearch_value(&v).unwrap_err();
        assert_eq!(err.kind, super::super::FailureKind::Other);
        assert!(err.message.contains("quota exceeded"));

        // Top-level results array also accepted when code == 0 or absent.
        let ok = json!({"results": [{"title": "a", "url": "https://a.com", "snippet": "s"}]});
        assert_eq!(parse_anysearch_value(&ok).unwrap().len(), 1);
    }
}
