//! Exa search provider (free MCP + keyed REST).

use super::{
    build_domain_query,     BROWSER_UA, ProviderCaps, ProviderCred, ProviderError, RawHit, SearchProvider, SearchRequest,
    endpoint_url, field_str, http_error, is_http_url, json_from_text, map_reqwest_err, mcp_call,
    truncate_chars,
};
use crate::search::query::{extract_date, recency_days};
use crate::search::rank::{now_unix_secs, unix_secs_to_date};
use serde_json::{Value, json};
use std::time::Duration;

const DEFAULT_MCP_URL: &str = "https://mcp.exa.ai/mcp";
const DEFAULT_REST_URL: &str = "https://api.exa.ai/search";

#[derive(Debug, Default)]
pub struct ExaProvider;

impl ExaProvider {
    pub fn new() -> Self {
        Self
    }
}

fn clean_exa_date(raw: &str) -> String {
    let s = raw.trim();
    if extract_date(s).is_some() {
        s.to_string()
    } else {
        String::new()
    }
}

pub(crate) fn parse_exa_results_value(v: &Value, source: &str) -> Vec<RawHit> {
    let Some(items) = v.get("results").and_then(|r| r.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let url = field_str(item, "url");
        if !is_http_url(&url) {
            continue;
        }
        let text = field_str(item, "text");
        let snippet = if !text.is_empty() {
            text
        } else {
            item.get("highlights")
                .and_then(|h| h.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
                .unwrap_or_default()
        };
        out.push(RawHit {
            title: field_str(item, "title"),
            url,
            snippet: truncate_chars(&snippet, 800),
            published_at: clean_exa_date(&field_str(item, "publishedDate")),
            sources: vec![source.to_string()],
        });
    }
    out
}

fn is_field_header(line: &str) -> bool {
    let l = line.trim_start();
    l.starts_with("URL:") || l.starts_with("Published:") || l.starts_with("Author:") || l.starts_with("Score:")
}

/// Parse Exa's segmented MCP text format (`Title:` / `URL:` / `Published:` / `Highlights:`).
pub(crate) fn parse_exa_blocks(text: &str, source: &str) -> Vec<RawHit> {
    let normalized = text.replace("\r\n", "\n");
    // Locate every `Title:` that begins a line.
    let mut starts: Vec<usize> = Vec::new();
    let mut offset = 0usize;
    for line in normalized.split_inclusive('\n') {
        let bare = line.trim_end_matches('\n');
        if bare.trim_start().starts_with("Title:") {
            let leading = bare.len() - bare.trim_start().len();
            starts.push(offset + leading);
        }
        offset += line.len();
    }

    let mut out = Vec::new();
    for (idx, &start) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).copied().unwrap_or(normalized.len());
        let block = &normalized[start..end];
        let mut title = String::new();
        let mut url = String::new();
        let mut published = String::new();
        let mut in_highlights = false;
        let mut hl_lines: Vec<&str> = Vec::new();

        for (line_no, line) in block.lines().enumerate() {
            let lt = line.trim_start();
            if line_no == 0 && lt.starts_with("Title:") {
                title = lt["Title:".len()..].trim().to_string();
                continue;
            }
            if let Some(rest) = lt.strip_prefix("Title:") {
                // Mid-block `Title:` without line start (shouldn't happen due to splitting, defensive).
                title = rest.trim().to_string();
                in_highlights = false;
                continue;
            }
            if let Some(rest) = lt.strip_prefix("URL:") {
                url = rest.trim().to_string();
                in_highlights = false;
                continue;
            }
            if let Some(rest) = lt.strip_prefix("Published:") {
                published = rest.trim().to_string();
                in_highlights = false;
                continue;
            }
            if lt.starts_with("Author:") || lt.starts_with("Score:") {
                in_highlights = false;
                continue;
            }
            if lt.starts_with("Highlights:") {
                in_highlights = true;
                let rest = lt["Highlights:".len()..].trim();
                if !rest.is_empty() {
                    hl_lines.push(rest);
                }
                continue;
            }
            if in_highlights {
                if is_field_header(line) {
                    in_highlights = false;
                } else {
                    hl_lines.push(line);
                }
            }
        }

        if !is_http_url(&url) {
            continue;
        }
        let snippet = hl_lines.join("\n").trim().to_string();
        out.push(RawHit {
            title: if title.is_empty() { url.clone() } else { title },
            url,
            snippet: truncate_chars(&snippet, 800),
            published_at: clean_exa_date(&published),
            sources: vec![source.to_string()],
        });
    }
    out
}

pub(crate) fn parse_exa_mcp_text(text: &str, source: &str) -> Result<Vec<RawHit>, ProviderError> {
    if let Some(v) = json_from_text(text) {
        if v.get("results").and_then(|r| r.as_array()).is_some() {
            return Ok(parse_exa_results_value(&v, source));
        }
    }
    let hits = parse_exa_blocks(text, source);
    if !hits.is_empty() {
        return Ok(hits);
    }
    if text.to_ascii_lowercase().contains("no results") {
        return Ok(Vec::new());
    }
    Err(ProviderError::other("exa MCP: unrecognised search response format"))
}

#[async_trait::async_trait]
impl SearchProvider for ExaProvider {
    fn id(&self) -> &'static str {
        "exa"
    }

    fn supports_free(&self) -> bool {
        true
    }

    fn caps(&self, keyed: bool) -> ProviderCaps {
        if keyed {
            ProviderCaps { server_side_domains: true, server_side_recency: true }
        } else {
            ProviderCaps { server_side_domains: false, server_side_recency: false }
        }
    }

    async fn search(
        &self,
        req: &SearchRequest,
        cred: &ProviderCred,
        client: &reqwest::Client,
    ) -> Result<Vec<RawHit>, ProviderError> {
        if cred.use_keyed() {
            let key = cred.non_blank_key().unwrap_or("");
            let endpoint = endpoint_url(cred, DEFAULT_REST_URL);
            let query = if req.query.trim().is_empty() { req.raw_query.clone() } else { req.query.clone() };
            let mut body = json!({
                "query": query,
                "numResults": req.limit,
                "contents": {"highlights": {"maxCharacters": 800}},
            });
            if !req.domains.is_empty() {
                body["includeDomains"] = json!(req.domains);
            }
            if !req.exclude_domains.is_empty() {
                body["excludeDomains"] = json!(req.exclude_domains);
            }
            if let Some(days) = req.recency.as_deref().and_then(recency_days) {
                let cutoff = unix_secs_to_date(now_unix_secs() - days * 86_400);
                body["startPublishedDate"] = json!(format!("{cutoff}T00:00:00.000Z"));
            }

            let fut = async {
                let resp = client
                    .post(&endpoint)
                    .header(reqwest::header::USER_AGENT, BROWSER_UA)
                    .header("x-api-key", key)
                    .json(&body)
                    .send()
                    .await
                    .map_err(map_reqwest_err)?;
                let status = resp.status();
                if !status.is_success() {
                    let retry = resp
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let text = resp.text().await.map_err(map_reqwest_err)?;
                    let err = http_error(status.as_u16(), retry.as_deref(), &text, &[key]);
                    return Err(err);
                }
                let text = resp.text().await.map_err(map_reqwest_err)?;
                let v: Value = serde_json::from_str(&text)
                    .map_err(|_| ProviderError::other("exa: invalid JSON response"))?;
                Ok(parse_exa_results_value(&v, self.id()))
            };
            return match tokio::time::timeout(Duration::from_secs(30), fut).await {
                Ok(r) => r,
                Err(_) => Err(ProviderError::timeout("exa request timed out")),
            };
        }

        let endpoint = endpoint_url(cred, DEFAULT_MCP_URL);
        let q = build_domain_query(req);
        let args = json!({"query": q, "numResults": req.limit});
        let text = mcp_call(client, &endpoint, "web_search_exa", args, Duration::from_secs(30)).await?;
        parse_exa_mcp_text(&text, self.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_segmented_text_with_preamble_author_na_and_last_chunk() {
        let text = "Found 2 results for \"deepseek\":\nSome explanation before results.\n\n\
                    Title: DeepSeek | Into the Unknown\n\
                    URL: https://www.deepseek.com/en/\n\
                    Published: N/A\n\
                    Author: DeepSeek Team\n\
                    Highlights:\nFirst highlight line\nsecond highlight line\n\n\
                    Title: Second Post\n\
                    URL: https://blog.example.com/post\n\
                    Published: 2025-06-01T12:00:00.000Z\n\
                    Highlights: inline highlight here";
        let hits = parse_exa_mcp_text(text, "exa").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].title, "DeepSeek | Into the Unknown");
        assert_eq!(hits[0].url, "https://www.deepseek.com/en/");
        assert_eq!(hits[0].published_at, "", "N/A must normalize to empty");
        assert_eq!(hits[0].snippet, "First highlight line\nsecond highlight line");
        assert_eq!(hits[1].url, "https://blog.example.com/post");
        assert_eq!(hits[1].published_at, "2025-06-01T12:00:00.000Z");
        assert_eq!(hits[1].snippet, "inline highlight here");
    }

    #[test]
    fn parses_json_mcp_and_rest_formats() {
        let text = json!({"results": [{
            "title": "T", "url": "https://example.com", "text": "",
            "highlights": ["h1", "h2"], "publishedDate": "2025-03-04T00:00:00Z"
        }]})
        .to_string();
        let hits = parse_exa_mcp_text(&text, "exa").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].snippet, "h1 h2");
        assert_eq!(hits[0].published_at, "2025-03-04T00:00:00Z");

        assert!(matches!(
            parse_exa_mcp_text("No results matched the site restriction", "exa"),
            Ok(v) if v.is_empty()
        ));
    }

    #[test]
    fn caps_reflect_free_domain_ignorance() {
        let p = ExaProvider::new();
        assert!(!p.caps(false).server_side_domains);
        assert!(p.caps(true).server_side_domains && p.caps(true).server_side_recency);
    }
}
